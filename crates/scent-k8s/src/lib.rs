//! The Kubernetes side of scent.
//!
//! A target (a pod, or a workload that owns pods) resolves to pods. Each pod
//! gets a probe: the scent binary in its network namespace, attached over the
//! API with stdin and stdout. The probe captures and writes events as JSON
//! lines; when the local side detaches, stdin closes and the probe exits.
//!
//! - **Ephemeral** (default): an ephemeral container in the pod. It shares the
//!   pod network namespace and, with `targetContainerName`, the processes of
//!   the target container. It needs `patch` on `pods/ephemeralcontainers` and
//!   `create` on `pods/attach`. The container stays in the pod spec (stopped)
//!   until the pod is replaced; Kubernetes cannot remove it.
//! - **Node**: a Job with one privileged pod (`hostNetwork`, `hostPID`) on
//!   the pod's node. It finds the pod's processes by cgroup, its host-side
//!   interface, and captures there. scent deletes the Job when it stops; if
//!   scent dies instead, the probe sees stdin close and exits, and Kubernetes
//!   deletes the finished Job (`ttlSecondsAfterFinished: 0`).

use std::fmt;
use std::time::Duration;

use k8s_openapi::api::apps::v1::{DaemonSet, Deployment, ReplicaSet, StatefulSet};
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::api::core::v1::{Pod, Service};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::api::{Api, AttachParams, DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::config::KubeConfigOptions;
use kube::{Client, Config};
use scent_core::event::Event;
use scent_core::store::{Batch, PodRef, SourceId};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub const DEFAULT_IMAGE: &str = concat!("ghcr.io/racetozero/scent:", env!("CARGO_PKG_VERSION"));
/// A node probe's Job makes its pod.
const JOB_POD_TIMEOUT: Duration = Duration::from_secs(30);
const READY_TIMEOUT: Duration = Duration::from_secs(120);
/// The probe's first line (its Hello, or an End with the reason it failed).
const HELLO_TIMEOUT: Duration = Duration::from_secs(30);
/// One API call around a probe start (create, patch, delete): the client
/// sets no read timeout, so a server that stops answering would hang it.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest one probe start takes; past it, the start fails even when an
/// API call hangs.
pub const START_TIMEOUT: Duration = Duration::from_secs(
    JOB_POD_TIMEOUT.as_secs() + READY_TIMEOUT.as_secs() + HELLO_TIMEOUT.as_secs(),
);
const NODE_CONTAINER: &str = "probe";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    NotFound,
    Invalid,
    Forbidden,
    /// The API failed or did not answer in time: worth another try.
    Api,
    /// The probe itself cannot run here (image, exit, no capture): trying
    /// again gives the same result.
    Probe,
}

#[derive(Debug)]
pub struct Error {
    pub kind: Kind,
    pub message: String,
    pub fix: Option<String>,
}

impl Error {
    fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            fix: None,
        }
    }

    fn fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// Map an API error with what scent was doing.
fn api(doing: &str, error: kube::Error) -> Error {
    match &error {
        kube::Error::Api(status) if status.code == 404 => {
            Error::new(Kind::NotFound, format!("{doing}: not found ({})", status.message))
        }
        kube::Error::Api(status) if status.code == 403 => Error::new(
            Kind::Forbidden,
            format!("{doing}: forbidden ({})", status.message),
        ),
        kube::Error::Api(status) => Error::new(Kind::Api, format!("{doing}: {} ({})", status.message, status.code)),
        _ => Error::new(Kind::Api, format!("{doing}: {error}"))
            .fix("Check that the cluster is reachable with `kubectl get pods`, or choose a context with --context."),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadKind {
    Pod,
    Deployment,
    StatefulSet,
    DaemonSet,
    ReplicaSet,
    Job,
    CronJob,
    Service,
}

impl WorkloadKind {
    pub fn as_str(self) -> &'static str {
        match self {
            WorkloadKind::Pod => "pod",
            WorkloadKind::Deployment => "deployment",
            WorkloadKind::StatefulSet => "statefulset",
            WorkloadKind::DaemonSet => "daemonset",
            WorkloadKind::ReplicaSet => "replicaset",
            WorkloadKind::Job => "job",
            WorkloadKind::CronJob => "cronjob",
            WorkloadKind::Service => "service",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub kind: WorkloadKind,
    pub name: String,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.kind.as_str(), self.name)
    }
}

/// Read `kind/name` the way kubectl writes it; a bare name is a pod.
pub fn parse_target(text: &str) -> Result<Target, Error> {
    let (kind, name) = match text.split_once('/') {
        Some((kind, name)) => (kind, name),
        None => ("pod", text),
    };
    let kind = match kind.to_ascii_lowercase().as_str() {
        "po" | "pod" | "pods" => WorkloadKind::Pod,
        "deploy" | "deployment" | "deployments" => WorkloadKind::Deployment,
        "sts" | "statefulset" | "statefulsets" => WorkloadKind::StatefulSet,
        "ds" | "daemonset" | "daemonsets" => WorkloadKind::DaemonSet,
        "rs" | "replicaset" | "replicasets" => WorkloadKind::ReplicaSet,
        "job" | "jobs" => WorkloadKind::Job,
        "cj" | "cronjob" | "cronjobs" => WorkloadKind::CronJob,
        "svc" | "service" | "services" => WorkloadKind::Service,
        other => {
            return Err(Error::new(Kind::Invalid, format!("`{other}` is not a kind scent can capture"))
                .fix("Use pod/NAME, deploy/NAME, sts/NAME, ds/NAME, rs/NAME, job/NAME, cronjob/NAME or svc/NAME."));
        }
    };
    let valid = !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    if !valid {
        return Err(Error::new(
            Kind::Invalid,
            format!("`{name}` is not a valid Kubernetes name"),
        )
        .fix("Names use lower-case letters, digits, '-' and '.'; copy it from `kubectl get`."));
    }
    Ok(Target {
        kind,
        name: name.to_owned(),
    })
}

/// A label selector as the API's `labelSelector` string.
pub fn selector_string(selector: &LabelSelector) -> String {
    let mut parts: Vec<String> = selector
        .match_labels
        .iter()
        .flatten()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    for e in selector.match_expressions.iter().flatten() {
        let values = e.values.clone().unwrap_or_default().join(",");
        parts.push(match e.operator.as_str() {
            "In" => format!("{} in ({values})", e.key),
            "NotIn" => format!("{} notin ({values})", e.key),
            "Exists" => e.key.clone(),
            "DoesNotExist" => format!("!{}", e.key),
            _ => continue,
        });
    }
    parts.sort();
    parts.join(",")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Ephemeral,
    Node,
}

#[derive(Clone, Debug)]
pub struct ProbeOptions {
    pub via: Via,
    pub image: String,
    pub container: Option<String>,
    pub probe_namespace: Option<String>,
    /// Extra `scent probe` arguments (timeouts, method).
    pub args: Vec<String>,
    /// The longest a probe may run; it exits by itself after this.
    pub max_duration: Duration,
}

impl ProbeOptions {
    /// The `scent probe` arguments every probe gets.
    fn probe_args(&self) -> impl Iterator<Item = String> + '_ {
        self.args.iter().cloned().chain([
            "--max-duration".to_owned(),
            format!("{}s", self.max_duration.as_secs()),
        ])
    }
}

/// The permissions every capture needs (pods, and each --via mode), as
/// (verb, API group, resource, subresource, why): `scent doctor --k8s`
/// checks this list, and a failed one makes scent not ready. A workload
/// target also needs `get` on its own kind (and a CronJob `list` on jobs);
/// those are left out, so a user who may read only deployments still passes.
pub const PERMISSIONS: [(&str, &str, &str, Option<&str>, &str); 7] = [
    ("list", "", "pods", None, "resolve workloads to pods"),
    ("get", "", "pods", None, "wait for the probe to run"),
    (
        "patch",
        "",
        "pods",
        Some("ephemeralcontainers"),
        "add the probe container (--via ephemeral)",
    ),
    (
        "create",
        "",
        "pods",
        Some("attach"),
        "stream events from the probe",
    ),
    (
        "create",
        "batch",
        "jobs",
        None,
        "create node probe jobs (--via node)",
    ),
    (
        "patch",
        "batch",
        "jobs",
        None,
        "extend a node probe's deadline once it runs (--via node)",
    ),
    (
        "delete",
        "batch",
        "jobs",
        None,
        "delete node probe jobs (--via node)",
    ),
];

/// A node probe Job must start within this, or Kubernetes ends it: a scent
/// killed while the image still pulls leaves it for at most this long.
const START_DEADLINE: Duration = Duration::from_secs(300);

pub struct Cluster {
    client: Client,
    pub namespace: String,
}

/// What a target resolved to.
pub struct Resolved {
    /// `deployment/api`, `pod/web-0`, `selector app=x`.
    pub label: String,
    finder: Finder,
}

enum Finder {
    Pod(String),
    Selector(String),
    /// A CronJob: pods of the Jobs it owns.
    CronJob(String),
}

pub fn pod_ref(pod: &Pod, workload: &str) -> PodRef {
    let spec = pod.spec.as_ref();
    let status = pod.status.as_ref();
    PodRef {
        namespace: pod.metadata.namespace.clone().unwrap_or_default(),
        name: pod.metadata.name.clone().unwrap_or_default(),
        node: spec.and_then(|s| s.node_name.clone()),
        workload: Some(workload.to_owned()),
        ip: status
            .and_then(|s| s.pod_ip.as_deref())
            .and_then(|ip| ip.parse().ok()),
        host_network: spec.and_then(|s| s.host_network).unwrap_or(false),
    }
}

pub fn is_running(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_none()
        && pod.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Running")
}

impl Cluster {
    pub async fn connect(context: Option<&str>, namespace: Option<&str>) -> Result<Self, Error> {
        let options = KubeConfigOptions {
            context: context.map(str::to_owned),
            ..KubeConfigOptions::default()
        };
        let fix = "Check KUBECONFIG or ~/.kube/config, and the --context name (`kubectl config get-contexts`).";
        let config = match context {
            Some(_) => Config::from_kubeconfig(&options)
                .await
                .map_err(|e| e.to_string()),
            None => Config::infer().await.map_err(|e| e.to_string()),
        }
        .map_err(|e| {
            Error::new(
                Kind::Invalid,
                format!("cannot load the Kubernetes configuration: {e}"),
            )
            .fix(fix)
        })?;
        let namespace = namespace
            .map(str::to_owned)
            .unwrap_or_else(|| config.default_namespace.clone());
        let client = Client::try_from(config).map_err(|e| {
            Error::new(Kind::Api, format!("cannot create a Kubernetes client: {e}"))
        })?;
        Ok(Self { client, namespace })
    }

    fn pods(&self) -> Api<Pod> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    async fn selector_of<K>(
        &self,
        name: &str,
        what: &str,
        get: impl Fn(&K) -> Option<LabelSelector>,
    ) -> Result<String, Error>
    where
        K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope, DynamicType = ()>
            + Clone
            + serde::de::DeserializeOwned
            + fmt::Debug,
    {
        let resources: Api<K> = Api::namespaced(self.client.clone(), &self.namespace);
        let object = resources
            .get(name)
            .await
            .map_err(|e| api_error_for(e, what, name, &self.namespace))?;
        let selector = get(&object).ok_or_else(|| {
            Error::new(Kind::Invalid, format!("{what}/{name} has no pod selector"))
        })?;
        Ok(selector_string(&selector))
    }

    /// Resolve a target or a label selector to pods.
    pub async fn resolve(
        &self,
        target: Option<&Target>,
        selector: Option<&str>,
    ) -> Result<Resolved, Error> {
        let (label, finder) = match (target, selector) {
            (_, Some(selector)) => (
                format!("selector {selector}"),
                Finder::Selector(selector.to_owned()),
            ),
            (Some(t), None) => {
                let finder = match t.kind {
                    WorkloadKind::Pod => Finder::Pod(t.name.clone()),
                    WorkloadKind::Deployment => Finder::Selector(
                        self.selector_of::<Deployment>(&t.name, "deployment", |d| {
                            d.spec.as_ref().map(|s| s.selector.clone())
                        })
                        .await?,
                    ),
                    WorkloadKind::StatefulSet => Finder::Selector(
                        self.selector_of::<StatefulSet>(&t.name, "statefulset", |d| {
                            d.spec.as_ref().map(|s| s.selector.clone())
                        })
                        .await?,
                    ),
                    WorkloadKind::DaemonSet => Finder::Selector(
                        self.selector_of::<DaemonSet>(&t.name, "daemonset", |d| {
                            d.spec.as_ref().map(|s| s.selector.clone())
                        })
                        .await?,
                    ),
                    WorkloadKind::ReplicaSet => Finder::Selector(
                        self.selector_of::<ReplicaSet>(&t.name, "replicaset", |d| {
                            d.spec.as_ref().map(|s| s.selector.clone())
                        })
                        .await?,
                    ),
                    WorkloadKind::Job => Finder::Selector(
                        self.selector_of::<Job>(&t.name, "job", |d| {
                            d.spec.as_ref().and_then(|s| s.selector.clone())
                        })
                        .await?,
                    ),
                    WorkloadKind::Service => Finder::Selector(
                        self.selector_of::<Service>(&t.name, "service", |s| {
                            let labels = s.spec.as_ref()?.selector.clone()?;
                            Some(LabelSelector {
                                match_labels: Some(labels),
                                match_expressions: None,
                            })
                        })
                        .await?,
                    ),
                    WorkloadKind::CronJob => {
                        let api: Api<CronJob> =
                            Api::namespaced(self.client.clone(), &self.namespace);
                        api.get(&t.name)
                            .await
                            .map_err(|e| api_error_for(e, "cronjob", &t.name, &self.namespace))?;
                        Finder::CronJob(t.name.clone())
                    }
                };
                (t.to_string(), finder)
            }
            (None, None) => {
                return Err(Error::new(Kind::Invalid, "no target given")
                    .fix("Pass a target such as deploy/api, or -l app=api."));
            }
        };
        let resolved = Resolved { label, finder };
        // Fails now, with a fix, when the target does not exist.
        self.find(&resolved).await?;
        Ok(resolved)
    }

    pub async fn find(&self, resolved: &Resolved) -> Result<Vec<Pod>, Error> {
        let pods = self.pods();
        match &resolved.finder {
            Finder::Pod(name) => {
                let pod = pods
                    .get(name)
                    .await
                    .map_err(|e| api_error_for(e, "pod", name, &self.namespace))?;
                Ok(vec![pod])
            }
            Finder::Selector(selector) => {
                let list = pods
                    .list(&ListParams::default().labels(selector))
                    .await
                    .map_err(|e| api(&format!("cannot list pods with {selector}"), e))?;
                Ok(list.items)
            }
            Finder::CronJob(name) => {
                let jobs: Api<Job> = Api::namespaced(self.client.clone(), &self.namespace);
                let owned: Vec<String> = jobs
                    .list(&ListParams::default())
                    .await
                    .map_err(|e| api("cannot list jobs", e))?
                    .items
                    .into_iter()
                    .filter(|j| {
                        j.metadata
                            .owner_references
                            .iter()
                            .flatten()
                            .any(|o| o.kind == "CronJob" && o.name == *name)
                    })
                    .filter_map(|j| j.metadata.name)
                    .collect();
                if owned.is_empty() {
                    return Ok(Vec::new());
                }
                let selector = format!("job-name in ({})", owned.join(","));
                let list = pods
                    .list(&ListParams::default().labels(&selector))
                    .await
                    .map_err(|e| api("cannot list the pods of the cronjob", e))?;
                Ok(list.items)
            }
        }
    }

    /// Ask the API server whether this user may `verb` the resource here.
    pub async fn can_i(
        &self,
        verb: &str,
        group: &str,
        resource: &str,
        subresource: Option<&str>,
    ) -> Result<bool, Error> {
        use k8s_openapi::api::authorization::v1::{
            ResourceAttributes, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
        };
        let review = SelfSubjectAccessReview {
            spec: SelfSubjectAccessReviewSpec {
                resource_attributes: Some(ResourceAttributes {
                    namespace: Some(self.namespace.clone()),
                    verb: Some(verb.to_owned()),
                    group: Some(group.to_owned()),
                    resource: Some(resource.to_owned()),
                    subresource: subresource.map(str::to_owned),
                    ..ResourceAttributes::default()
                }),
                ..SelfSubjectAccessReviewSpec::default()
            },
            ..SelfSubjectAccessReview::default()
        };
        let api: Api<SelfSubjectAccessReview> = Api::all(self.client.clone());
        let answer = api
            .create(&PostParams::default(), &review)
            .await
            .map_err(|e| self::api("cannot ask the API server for permissions", e))?;
        Ok(answer.status.is_some_and(|s| s.allowed))
    }

    /// The server version, to show that the connection works.
    pub async fn version(&self) -> Result<String, Error> {
        let info = self
            .client
            .apiserver_version()
            .await
            .map_err(|e| api("cannot reach the API server", e))?;
        Ok(info.git_version)
    }

    /// Start a probe for `pod`; `Ok` once the probe captures. Its events go
    /// to `tx`. A node probe started when `cancel` turns true is deleted
    /// again, so stopping scent mid-start leaves no privileged Job.
    pub async fn start_probe(
        &self,
        pod: &Pod,
        options: &ProbeOptions,
        tx: tokio::sync::mpsc::Sender<Batch>,
        source: SourceId,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Probe, Error> {
        let name = pod.metadata.name.clone().unwrap_or_default();
        match options.via {
            Via::Ephemeral => tokio::time::timeout(
                START_TIMEOUT,
                self.start_ephemeral(pod, &name, options, tx, source),
            )
            .await
            .unwrap_or_else(|_| Err(start_timeout(&name))),
            Via::Node => {
                self.start_node(pod, &name, options, tx, source, cancel)
                    .await
            }
        }
    }

    async fn start_ephemeral(
        &self,
        pod: &Pod,
        name: &str,
        options: &ProbeOptions,
        tx: tokio::sync::mpsc::Sender<Batch>,
        source: SourceId,
    ) -> Result<Probe, Error> {
        let pods = self.pods();
        let target = options.container.clone().or_else(|| {
            pod.spec
                .as_ref()
                .and_then(|s| s.containers.first())
                .map(|c| c.name.clone())
        });
        let container = format!("scent-{}", suffix());
        let mut command = vec!["/scent".to_owned(), "probe".to_owned()];
        command.extend(options.probe_args());
        let mut spec = serde_json::json!({
            "name": container,
            "image": options.image,
            "imagePullPolicy": "IfNotPresent",
            "command": command,
            "stdin": true,
            "stdinOnce": true,
            "tty": false,
            "securityContext": {
                "runAsUser": 0,
                "runAsNonRoot": false,
                "capabilities": { "add": ["NET_RAW", "NET_ADMIN", "SYS_PTRACE"] }
            }
        });
        if let Some(target) = &target {
            spec["targetContainerName"] = serde_json::json!(target);
        }
        let patch = serde_json::json!({ "spec": { "ephemeralContainers": [spec] } });
        pods.patch_ephemeral_containers(name, &PatchParams::default(), &Patch::Strategic(&patch))
            .await
            .map_err(|e| {
                let error = api(&format!("cannot add an ephemeral container to pod {name}"), e);
                match error.kind {
                    Kind::Forbidden => error.fix(format!(
                        "Ask for `patch` on pods/ephemeralcontainers and `create` on pods/attach in namespace {}, or use --via node.",
                        self.namespace
                    )),
                    _ => error,
                }
            })?;
        self.wait_running(name, &container, true).await?;
        self.attach(name, &container, tx, source).await
    }

    async fn start_node(
        &self,
        pod: &Pod,
        name: &str,
        options: &ProbeOptions,
        tx: tokio::sync::mpsc::Sender<Batch>,
        source: SourceId,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Probe, Error> {
        let node = pod
            .spec
            .as_ref()
            .and_then(|s| s.node_name.clone())
            .ok_or_else(|| {
                Error::new(
                    Kind::Invalid,
                    format!("pod {name} is not scheduled on a node yet"),
                )
            })?;
        let uid = pod.metadata.uid.clone().unwrap_or_default();
        let mut command = vec![
            "/scent".to_owned(),
            "probe".to_owned(),
            "--pod-uid".to_owned(),
            uid,
        ];
        for ip in pod
            .status
            .as_ref()
            .and_then(|s| s.pod_ips.clone())
            .unwrap_or_default()
        {
            command.push("--pod-ip".into());
            command.push(ip.ip);
        }
        command.extend(options.probe_args());
        let namespace = options
            .probe_namespace
            .clone()
            .unwrap_or_else(|| self.namespace.clone());
        // A Job, not a bare pod: when the probe exits (scent detached,
        // crashed, or never attached within 5 minutes), the Job finishes and
        // Kubernetes deletes it and its pod (ttlSecondsAfterFinished). Until
        // it is attached its deadline is START_DEADLINE, so even an image
        // that never pulls is gone 5 minutes after a killed scent. No cleanup
        // depends on scent staying alive.
        let job: Job = serde_json::from_value(serde_json::json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "generateName": "scent-probe-",
                "namespace": namespace,
                "labels": { "app.kubernetes.io/name": "scent", "app.kubernetes.io/component": "probe" }
            },
            "spec": {
                "ttlSecondsAfterFinished": 0,
                "backoffLimit": 0,
                "activeDeadlineSeconds": START_DEADLINE.as_secs(),
                "template": {
                    "metadata": {
                        "labels": { "app.kubernetes.io/name": "scent", "app.kubernetes.io/component": "probe" }
                    },
                    "spec": {
                        "nodeName": node,
                        "hostNetwork": true,
                        "hostPID": true,
                        "restartPolicy": "Never",
                        "terminationGracePeriodSeconds": 1,
                        "tolerations": [{ "operator": "Exists" }],
                        "containers": [{
                            "name": NODE_CONTAINER,
                            "image": options.image,
                            "imagePullPolicy": "IfNotPresent",
                            "command": command,
                            "stdin": true,
                            "stdinOnce": true,
                            "securityContext": { "privileged": true }
                        }]
                    }
                }
            }
        }))
        .map_err(|e| Error::new(Kind::Invalid, format!("cannot build the probe job: {e}")))?;
        let jobs: Api<Job> = Api::namespaced(self.client.clone(), &namespace);
        // Should the create time out after the server made the Job, the
        // probe is never attached and the Job ends at its start deadline.
        let created = tokio::time::timeout(CALL_TIMEOUT, jobs.create(&PostParams::default(), &job))
            .await
            .map_err(|_| start_timeout(name))?
            .map_err(|e| {
                api(&format!("cannot create a privileged probe job in namespace {namespace}"), e).fix(
                    "Node mode needs `create`, `patch` and `delete` on jobs, `get` and `list` on pods, and a namespace that allows privileged pods (pod-security.kubernetes.io/enforce=privileged). Choose one with --probe-namespace, or use --via ephemeral.",
                )
            })?;
        let job_name = created.metadata.name.clone().unwrap_or_default();
        let cleanup = NodeJob {
            api: jobs,
            name: job_name.clone(),
        };
        let probe_cluster = Cluster {
            client: self.client.clone(),
            namespace,
        };
        let started = async {
            let probe_name = probe_cluster.job_pod(&job_name).await?;
            probe_cluster
                .wait_running(&probe_name, NODE_CONTAINER, false)
                .await?;
            probe_cluster
                .attach(&probe_name, NODE_CONTAINER, tx, source)
                .await
        };
        let result = tokio::select! {
            result = tokio::time::timeout(START_TIMEOUT, started) => {
                result.unwrap_or_else(|_| Err(start_timeout(name)))
            }
            _ = cancel.wait_for(|stop| *stop) => {
                Err(Error::new(Kind::Api, "scent stopped before the probe started"))
            }
        };
        // Attached: give the Job the whole capture. Should the patch fail,
        // the probe is stopped and deleted now rather than ending mid-capture.
        let result = match result {
            Ok(probe) => {
                let deadline = options.max_duration + Duration::from_secs(60);
                let patch =
                    serde_json::json!({ "spec": { "activeDeadlineSeconds": deadline.as_secs() } });
                let patched = tokio::time::timeout(
                    CALL_TIMEOUT,
                    cleanup
                        .api
                        .patch(&job_name, &PatchParams::default(), &Patch::Merge(&patch)),
                )
                .await;
                match patched {
                    Ok(Ok(_)) => Ok(probe),
                    Ok(Err(e)) => {
                        probe.stop().await;
                        Err(api(
                            &format!("cannot extend the deadline of probe job {job_name}"),
                            e,
                        )
                        .fix(
                            "Node mode needs `patch` on jobs too; check with `scent doctor --k8s`.",
                        ))
                    }
                    Err(_) => {
                        probe.stop().await;
                        Err(start_timeout(name))
                    }
                }
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(probe) => Ok(Probe {
                cleanup: Some(cleanup),
                ..probe
            }),
            Err(error) => {
                cleanup.delete().await;
                Err(error)
            }
        }
    }

    /// The pod of a probe Job, once the Job controller made it.
    async fn job_pod(&self, job: &str) -> Result<String, Error> {
        let pods = self.pods();
        // `job-name`, not `batch.kubernetes.io/job-name`: only 1.27+ sets that.
        let selector = format!("job-name={job}");
        let deadline = tokio::time::Instant::now() + JOB_POD_TIMEOUT;
        loop {
            let list = pods
                .list(&ListParams::default().labels(&selector))
                .await
                .map_err(|e| api(&format!("cannot list the pods of job {job}"), e))?;
            if let Some(name) = list.items.into_iter().find_map(|p| p.metadata.name) {
                return Ok(name);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::new(
                    Kind::Api,
                    format!(
                        "job {job} made no pod within {} s",
                        JOB_POD_TIMEOUT.as_secs()
                    ),
                )
                .fix(format!(
                    "Look at `kubectl describe job {job} -n {}`.",
                    self.namespace
                )));
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    /// Wait until `container` runs; turn image and config failures into errors
    /// that say how to fix them.
    async fn wait_running(&self, pod: &str, container: &str, ephemeral: bool) -> Result<(), Error> {
        let pods = self.pods();
        let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
        loop {
            let current = pods
                .get(pod)
                .await
                .map_err(|e| api(&format!("cannot read pod {pod}"), e))?;
            let status = current.status.unwrap_or_default();
            let statuses = if ephemeral {
                status.ephemeral_container_statuses.unwrap_or_default()
            } else {
                status.container_statuses.unwrap_or_default()
            };
            if let Some(state) = statuses
                .iter()
                .find(|s| s.name == container)
                .and_then(|s| s.state.clone())
            {
                if state.running.is_some() {
                    return Ok(());
                }
                if let Some(done) = state.terminated {
                    return Err(Error::new(
                        Kind::Probe,
                        format!(
                            "the scent probe in pod {pod} exited ({}): {}",
                            done.reason.unwrap_or_default(),
                            done.message.unwrap_or_default()
                        ),
                    ));
                }
                if let Some(waiting) = state.waiting {
                    let reason = waiting.reason.unwrap_or_default();
                    let message = waiting.message.unwrap_or_default();
                    match reason.as_str() {
                        "ErrImagePull" | "ImagePullBackOff" | "InvalidImageName" => {
                            return Err(Error::new(Kind::Probe, format!("the probe image cannot be pulled in pod {pod}: {reason} {message}"))
                                .fix("Mirror ghcr.io/racetozero/scent into a registry the cluster can reach and pass --image (or SCENT_IMAGE)."));
                        }
                        "CreateContainerConfigError"
                        | "CreateContainerError"
                        | "RunContainerError" => {
                            return Err(Error::new(Kind::Forbidden, format!("the probe container cannot start in pod {pod}: {reason} {message}"))
                                .fix("The pod or namespace may forbid root or added capabilities (runAsNonRoot, Pod Security \"restricted\"). Use --via node with a privileged --probe-namespace."));
                        }
                        _ => {}
                    }
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::new(
                    Kind::Api,
                    format!(
                        "the scent probe in pod {pod} did not start within {} s",
                        READY_TIMEOUT.as_secs()
                    ),
                )
                .fix(format!(
                    "Look at `kubectl describe pod {pod} -n {}`.",
                    self.namespace
                )));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Attach, send `start`, and wait for the probe's first line: its Hello
    /// (it captures) or an End with the reason it cannot.
    async fn attach(
        &self,
        pod_name: &str,
        container: &str,
        tx: tokio::sync::mpsc::Sender<Batch>,
        source: SourceId,
    ) -> Result<Probe, Error> {
        let pods = self.pods();
        let params = AttachParams::default()
            .container(container)
            .stdin(true)
            .stdout(true)
            .stderr(false)
            .tty(false);
        let mut attached = pods
            .attach(pod_name, &params)
            .await
            .map_err(|e| api(&format!("cannot attach to the probe in pod {pod_name}"), e))?;
        let mut stdin = attached
            .stdin()
            .ok_or_else(|| Error::new(Kind::Api, "the attach session has no stdin"))?;
        let stdout = attached
            .stdout()
            .ok_or_else(|| Error::new(Kind::Api, "the attach session has no stdout"))?;
        stdin.write_all(b"start\n").await.map_err(|e| {
            Error::new(
                Kind::Api,
                format!("cannot start the probe in pod {pod_name}: {e}"),
            )
        })?;
        let mut lines = BufReader::new(stdout).lines();
        let first = tokio::time::timeout(HELLO_TIMEOUT, lines.next_line()).await;
        let hello = match first {
            Ok(Ok(Some(line))) => match serde_json::from_str::<Event>(&line) {
                Ok(Event::End { reason }) => {
                    return Err(Error::new(
                        Kind::Probe,
                        format!(
                            "the probe in pod {pod_name} cannot capture: {}",
                            reason.unwrap_or_else(|| "it ended".into())
                        ),
                    ));
                }
                Ok(Event::Hello(info)) if info.wire != scent_core::event::WIRE_VERSION => {
                    return Err(Error::new(
                        Kind::Probe,
                        format!(
                            "the probe in pod {pod_name} is scent {} (event format {}); this scent reads format {}",
                            info.version,
                            info.wire,
                            scent_core::event::WIRE_VERSION
                        ),
                    )
                    .fix("Use a probe image of the same scent version (--image)."));
                }
                Ok(hello @ Event::Hello(_)) => hello,
                _ => {
                    return Err(Error::new(
                        Kind::Probe,
                        format!(
                            "the probe in pod {pod_name} wrote `{}` instead of its hello",
                            line.chars().take(120).collect::<String>()
                        ),
                    )
                    .fix("Use a probe image of the same scent version (--image)."));
                }
            },
            Ok(_) => {
                return Err(Error::new(
                    Kind::Api,
                    format!("the probe in pod {pod_name} closed its output before it started"),
                ));
            }
            Err(_) => {
                return Err(Error::new(
                    Kind::Api,
                    format!(
                        "the probe in pod {pod_name} did not answer within {} s",
                        HELLO_TIMEOUT.as_secs()
                    ),
                ));
            }
        };
        let reader = tokio::spawn(async move {
            // At once: the source counts as attached from its hello.
            if tx.send((source, vec![hello])).await.is_err() {
                return;
            }
            let mut batch = Vec::new();
            let mut bad = 0u32;
            loop {
                let line = match lines.next_line().await {
                    Ok(Some(line)) => line,
                    _ => break,
                };
                match serde_json::from_str::<Event>(&line) {
                    Ok(event) => {
                        let end = matches!(event, Event::End { .. });
                        batch.push(event);
                        // Lines arrive in bursts after each probe flush; send
                        // a batch when the burst ends.
                        if (end || lines.get_ref().buffer().is_empty())
                            && (tx.send((source, std::mem::take(&mut batch))).await.is_err() || end)
                        {
                            return;
                        }
                    }
                    Err(_) => {
                        bad += 1;
                        if bad == 1 {
                            let warning = Event::Warning {
                                message: format!(
                                    "the probe wrote a line scent cannot read: {}",
                                    line.chars().take(120).collect::<String>()
                                ),
                            };
                            let _ = tx.send((source, vec![warning])).await;
                        }
                    }
                }
            }
            batch.push(Event::End {
                reason: Some("the probe connection closed".into()),
            });
            let _ = tx.send((source, batch)).await;
        });
        Ok(Probe {
            stdin,
            attached,
            reader,
            cleanup: None,
        })
    }
}

fn start_timeout(pod: &str) -> Error {
    Error::new(
        Kind::Api,
        format!("the probe for pod {pod} did not start within {} s", START_TIMEOUT.as_secs()),
    )
    .fix("Check that the API server answers (`kubectl get pods`) and that the cluster can pull the probe image (--image).")
}

fn api_error_for(error: kube::Error, kind: &str, name: &str, namespace: &str) -> Error {
    api(
        &format!("cannot read {kind}/{name} in namespace {namespace}"),
        error,
    )
    .fix(format!(
        "List them with `kubectl get {kind} -n {namespace}`, or pass -n NAMESPACE."
    ))
}

/// A short random-enough suffix for container names.
fn suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut value = (nanos as u64) ^ u64::from(std::process::id()).rotate_left(32);
    let mut out = String::new();
    for _ in 0..6 {
        out.push(char::from(
            b"abcdefghijklmnopqrstuvwxyz0123456789"[(value % 36) as usize],
        ));
        value /= 36;
    }
    out
}

/// A node probe Job. Deleting it deletes its pod (background propagation).
struct NodeJob {
    api: Api<Job>,
    name: String,
}

impl NodeJob {
    async fn delete(&self) {
        let params = DeleteParams {
            grace_period_seconds: Some(0),
            ..DeleteParams::background()
        };
        // Bounded: should the API not answer, the Job still ends at its
        // deadline and Kubernetes deletes it (ttlSecondsAfterFinished).
        let _ = tokio::time::timeout(CALL_TIMEOUT, self.api.delete(&self.name, &params)).await;
    }
}

/// A running probe. [`Probe::stop`] detaches it, which ends it, and deletes a
/// node probe pod.
pub struct Probe {
    stdin: tokio::io::WriteHalf<tokio::io::SimplexStream>,
    attached: kube::api::AttachedProcess,
    reader: tokio::task::JoinHandle<()>,
    cleanup: Option<NodeJob>,
}

impl Probe {
    /// The probe ended on its own (it exited, or the connection dropped); its
    /// source already has the End event.
    pub fn ended(&self) -> bool {
        self.reader.is_finished()
    }

    pub async fn stop(self) {
        let Probe {
            mut stdin,
            attached,
            reader,
            cleanup,
        } = self;
        // Closing stdin ends the probe; give it a moment to send its last
        // events and the end marker.
        let _ = stdin.shutdown().await;
        let _ = tokio::time::timeout(Duration::from_secs(3), reader).await;
        attached.abort();
        if let Some(cleanup) = cleanup {
            cleanup.delete().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelectorRequirement;
    use std::collections::BTreeMap;

    #[test]
    fn targets_parse_like_kubectl() {
        assert_eq!(
            parse_target("deploy/api").unwrap(),
            Target {
                kind: WorkloadKind::Deployment,
                name: "api".into()
            }
        );
        assert_eq!(parse_target("web-0").unwrap().kind, WorkloadKind::Pod);
        assert_eq!(
            parse_target("CronJob/nightly").unwrap().kind,
            WorkloadKind::CronJob
        );
        let error = parse_target("node/x").unwrap_err();
        assert_eq!(error.kind, Kind::Invalid);
        assert!(error.fix.unwrap().contains("deploy/NAME"));
        assert!(parse_target("deploy/Bad_Name").is_err());
    }

    #[test]
    fn selectors_render_for_the_api() {
        let selector = LabelSelector {
            match_labels: Some(BTreeMap::from([("app".to_owned(), "api".to_owned())])),
            match_expressions: Some(vec![LabelSelectorRequirement {
                key: "tier".into(),
                operator: "In".into(),
                values: Some(vec!["web".into(), "edge".into()]),
            }]),
        };
        assert_eq!(selector_string(&selector), "app=api,tier in (web,edge)");
    }

    #[test]
    fn suffixes_are_container_name_safe() {
        let s = suffix();
        assert_eq!(s.len(), 6);
        assert!(
            s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
    }
}
