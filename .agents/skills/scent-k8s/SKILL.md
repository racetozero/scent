---
name: scent-k8s
description: Use `scent k8s` to find every host, IP and port that a Kubernetes pod or workload (Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, Service, label selector) reaches or fails to reach, for egress firewall, NetworkPolicy or proxy allowlist requests. Builds on the scent skill for agent mode and for reading results.
---

# scent k8s

Read the `scent` skill first for agent mode, errors and the result fields. Always add `--agent`.

```sh
scent k8s --agent deploy/api -n prod -d 60s
scent k8s --agent pod/web-0 -n shop
scent k8s --agent -l app=worker -n jobs --max-pods 5
scent k8s --agent cronjob/nightly -n batch -d 10m
```

Targets: `pod/NAME` (or a bare pod name), `deploy/`, `sts/`, `ds/`, `rs/`, `job/`, `cronjob/`, `svc/`, or `-l SELECTOR`. `--context` picks the kubeconfig context; `-n` the namespace; `-c` the container whose processes to see.

## How it captures

- `--via ephemeral` (default): adds an ephemeral container running the scent probe to each pod. It shares the pod network, needs `get`/`list` on pods, `patch` on `pods/ephemeralcontainers` and `create` on `pods/attach`, and adds NET_RAW, NET_ADMIN and SYS_PTRACE to that container. Kubernetes cannot remove ephemeral containers: the stopped container stays in the pod spec until the pod is replaced, and every try adds one, so scent never retries these. Tell the user before the first run.
- `--via node`: a Job with one privileged pod (hostNetwork, hostPID) on each target pod's node. It leaves nothing behind: scent deletes the Job when it stops (also on SIGTERM or Ctrl-C); if scent is killed, the probe exits as its connection drops and Kubernetes deletes the finished Job within seconds; if scent dies before the probe started (an image still pulling), the Job's 5-minute start deadline ends it. Timeouts and API errors get up to 3 starts. It needs `create`, `patch` and `delete` on jobs and `get`/`list` on pods, in a namespace that allows privileged pods (`--probe-namespace`). It needs consent: in agent mode it fails with `confirmation_required` until you add `--yes`. Add `--yes` only if the user agreed.
- Air-gapped clusters: the probe image is `ghcr.io/racetozero/scent:<version>`. With an image pull error, ask for a mirror and pass `--image REGISTRY/scent:TAG` (or `SCENT_IMAGE`).
- Check permissions first: `scent doctor --agent --k8s -n NAMESPACE`: one check per permission, and exit 5 when one is missing.
- With `--max-pods`, pods past the limit are not captured; `data.meta.warnings` says so.

The duration starts when the first probe runs, so image pulls do not shorten it. scent follows the workload: pods that start later are captured, pods that go away end. `meta.pods` lists each pod with `attached`, `ended` and `drops`.

## Kubernetes-specific reading

- `sources` in each destination are pod names. A destination seen from only some replicas can mean a code path, not a firewall.
- The firewall sees the node address, a NAT gateway or an egress gateway, not the pod address (`source_ips`). Ask the user which one before writing the request.
- A pod with `host_network` shares the node's traffic; its list includes the node's other traffic.
- Destinations through a service mesh sidecar or an egress proxy show as connections to that proxy; the `http` names (proxy CONNECT targets) show the real hosts.
- Cluster DNS search paths produce many NXDOMAIN lookups (`name.namespace.svc.cluster.local`); they do not belong in a firewall request.
