#!/bin/sh
# End-to-end packet capture check with Docker.
#
# A peer container plays the remote network: it accepts on 8080, refuses
# 8081 (nothing listens, the kernel answers RST), rejects 8082 with ICMP
# "administratively prohibited" and silently drops 8083. scent runs curl
# against each, plus one real HTTPS request, and the report must say so.
#
#   sh tests/capture_test.sh target/linux/debug/scent docker   # scent in a container
#   sudo sh tests/capture_test.sh target/debug/scent           # scent on this Linux host
set -eu

scent="${1:?usage: capture_test.sh SCENT_BINARY [docker]}"
mode="${2:-host}"
peer_name="scent-test-peer-$$"
result="$(mktemp)"

cleanup() {
    docker rm -f "$peer_name" >/dev/null 2>&1 || true
    rm -f "$result"
}
trap cleanup EXIT

docker run -d --name "$peer_name" --cap-add NET_ADMIN alpine sh -c '
    apk add -q iptables >/dev/null &&
    iptables -A INPUT -p tcp --dport 8082 -j REJECT --reject-with icmp-admin-prohibited &&
    iptables -A INPUT -p tcp --dport 8083 -j DROP &&
    touch /ready &&
    while true; do printf "HTTP/1.0 200 OK\r\n\r\nhi" | nc -l -p 8080; done' >/dev/null
i=0
until docker exec "$peer_name" test -f /ready 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || { echo "the peer did not start" >&2; docker logs "$peer_name" >&2; exit 1; }
    sleep 1
done
peer="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$peer_name")"
script="curl -s -o /dev/null -m 8 https://example.com;
curl -s -o /dev/null -m 3 http://$peer:8080;
curl -s -o /dev/null -m 3 http://$peer:8081;
curl -s -o /dev/null -m 3 http://$peer:8082;
curl -s -o /dev/null -m 4 http://$peer:8083;
true"

if [ "$mode" = docker ]; then
    dir="$(cd "$(dirname "$scent")" && pwd)"
    docker run --rm --cap-add NET_RAW --cap-add NET_ADMIN -v "$dir:/b:ro" alpine sh -c "
        apk add -q curl >/dev/null && /b/$(basename "$scent") run --agent -- sh -c '$script'" > "$result"
else
    "$scent" run --agent -- sh -c "$script" > "$result"
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "jq is required to check the result" >&2
    exit 1
fi
failed=0
check() {
    if jq -e "$1" "$result" >/dev/null; then
        echo "ok: $2"
    else
        echo "FAIL: $2"
        failed=1
    fi
}
check '.ok' "the envelope reports success"
check '.data.meta.sources[0].backend == "afpacket"' "packets were captured with AF_PACKET"
check '.data.destinations[] | select(.name == "example.com" and .via == "sni" and .verdict == "allowed")' "HTTPS to example.com is allowed and named by its TLS server name"
check '.data.dns[] | select(.name == "example.com" and .answered > 0)' "the DNS lookup of example.com is recorded"
check "(.data.destinations + (.data.unattributed // []))[] | select(.name == \"$peer\" and .port == 8080 and .verdict == \"allowed\")" "an open port is allowed"
# A refusal inside Docker takes well under a millisecond: the socket can be
# gone before its owner is read, so it may be listed as unattributed.
check "(.data.destinations + (.data.unattributed // []))[] | select(.name == \"$peer\" and .port == 8081 and .status == \"refused\")" "a closed port is refused"
check "(.data.destinations + (.data.unattributed // []))[] | select(.name == \"$peer\" and .port == 8082 and .status == \"rejected\")" "an ICMP prohibited answer is rejected"
check ".data.destinations[] | select(.name == \"$peer\" and .port == 8083 and .status == \"no_reply\")" "a silent drop is no reply"
check '[.data.destinations[] | select(.processes | index("curl"))] | length >= 2' "slower attempts are attributed to curl"
# IPv6 end to end over ::1 (the runner has no outside IPv6): a served port
# and a closed one, captured with --loopback on this host.
if [ "$mode" = host ] && grep -q '^0\{31\}1 ' /proc/net/if_inet6 2>/dev/null; then
    v6="$(mktemp)"
    "$scent" run --agent --loopback -- sh -c '
        python3 -m http.server --bind ::1 8091 >/dev/null 2>&1 & server=$!
        sleep 1
        curl -s -o /dev/null -m 3 -g "http://[::1]:8091/"
        curl -s -o /dev/null -m 3 -g "http://[::1]:8092/"
        kill $server' > "$v6"
    main="$result" result="$v6"
    check '(.data.destinations + (.data.unattributed // []))[] | select(.name == "::1" and .port == 8091 and .verdict == "allowed" and .direction == "egress")' "IPv6: a served port is the client's allowed egress"
    check '(.data.destinations + (.data.unattributed // []))[] | select(.name == "::1" and .port == 8092 and .status == "refused")' "IPv6: a closed port is refused"
    result="$main"
    rm -f "$v6"
fi
if [ "$failed" -ne 0 ]; then
    echo "destinations:"
    jq -c '.data.destinations[] | {name, port, status, verdict, via, processes}' "$result"
    echo "unattributed:"
    jq -c '(.data.unattributed // [])[] | {name, port, status, verdict, via}' "$result"
    echo "capture:"
    jq -c '{warnings: .data.meta.warnings, sources: .data.meta.sources, meta: .meta}' "$result"
    exit 1
fi
