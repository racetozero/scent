#!/bin/sh
# Capture a Deployment in a throwaway kind cluster, with ephemeral containers
# and with node probes. Uses its own kubeconfig; your contexts are untouched.
set -eu

cluster="scent-test-$$"
dir="$(mktemp -d)"
export KUBECONFIG="$dir/kubeconfig"
cleanup() {
    kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    rm -rf "$dir"
}
trap cleanup EXIT

kind create cluster --name "$cluster" --wait 120s
docker build -t scent:kind-test .
kind load docker-image scent:kind-test --name "$cluster"
cargo build -q -p scent
scent="target/debug/scent"

kubectl create deployment web --image=curlimages/curl --replicas=2 -- sh -c \
    'while true; do curl -s -m 3 https://example.com >/dev/null; sleep 2; done'
kubectl rollout status deployment/web --timeout=180s

"$scent" k8s deploy/web --image scent:kind-test --agent -d 15s > "$dir/eph.json"
jq -e '.data.destinations[] | select(.name == "example.com" and (.processes | index("curl")))' "$dir/eph.json" >/dev/null
jq -e '[.meta.pods[] | select(.attached)] | length == 2' "$dir/eph.json" >/dev/null
echo "ok: ephemeral containers captured both pods"

pod="$(kubectl get pod -l app=web -o jsonpath='{.items[0].metadata.name}')"
"$scent" k8s "pod/$pod" --via node --yes --image scent:kind-test --agent -d 10s > "$dir/node.json"
jq -e '.data.destinations[] | select(.name == "example.com")' "$dir/node.json" >/dev/null
# scent deletes the Job; Kubernetes then deletes its pod in the background.
i=0
until [ -z "$(kubectl get jobs,pods -A -l app.kubernetes.io/name=scent -o name)" ]; do
    i=$((i + 1))
    [ "$i" -lt 15 ] || { echo "FAIL: the node probe stayed after scent stopped" >&2; exit 1; }
    sleep 2
done
echo "ok: node mode captured the pod and removed its probe"

# A killed scent: the probe sees stdin close and exits, and Kubernetes
# deletes the finished Job and its pod.
"$scent" k8s "pod/$pod" --via node --yes --image scent:kind-test --agent -d 120s > /dev/null &
killed=$!
i=0
until [ "$(kubectl get pods -l app.kubernetes.io/name=scent -o jsonpath='{.items[0].status.phase}' 2>/dev/null)" = Running ]; do
    i=$((i + 1))
    [ "$i" -lt 180 ] || { echo "FAIL: the node probe did not start within 180 s" >&2; exit 1; }
    sleep 1
done
sleep 3
kill -9 "$killed"
i=0
until [ -z "$(kubectl get jobs,pods -A -l app.kubernetes.io/name=scent -o name)" ]; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || { echo "FAIL: the probe of a killed scent stayed" >&2; exit 1; }
    sleep 2
done
echo "ok: a killed scent left no node probe behind"
