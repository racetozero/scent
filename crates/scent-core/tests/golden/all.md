# Network access request: golden trace

Captured with scent VERSION from 2025-12-06T05:46:40Z to 2025-12-06T05:48:10Z (90 s).

## Source

- **local** (afpacket), source addresses before NAT: 10.0.0.2

The firewall sees the address after NAT (the node, NAT gateway or egress proxy address) when there is one.

## Blocked: please allow

| Destination | Port | Protocol | Result | Addresses seen | Name from | Process |
|---|---|---|---|---|---|---|
| 192.0.2.10 | 5000 | UDP | no reply | 192.0.2.10 | ip |  |
| 192.0.2.11 | 5001 | UDP | refused | 192.0.2.11 | ip |  |
| 192.0.2.99 | 9000 | TCP | unreachable | 192.0.2.99 | ip |  |
| 198.51.100.7 | 8443 | TCP | no reply | 198.51.100.7 | ip |  |
| 203.0.113.25 | 22 | TCP | rejected | 203.0.113.25 | ip |  |
| 203.0.113.25 | 25 | TCP | refused | 203.0.113.25 | ip |  |
| 203.0.113.25 | 81 | TCP | no reply, refused | 203.0.113.25 | ip |  |
| 2606:2800:220:1::248 | 22 | TCP | rejected | 2606:2800:220:1::248 | ip |  |
| 2606:2800:220:1::248 | 25 | TCP | refused | 2606:2800:220:1::248 | ip |  |
| blocked.example | 443 | TCP | reset | 104.16.0.1 | sni |  |
| 10.0.0.53 | 53 | UDP | open ×5, no reply ×3 | 10.0.0.53 | ip |  |
| 203.0.113.25 | 82 | TCP | open, refused | 203.0.113.25 | ip |  |
| pool.example.com | 443 | TCP | open, no reply | 198.18.0.1 198.18.0.2 | dns |  |

## Already reachable

| Destination | Port | Protocol | Result | Addresses seen | Name from | Process |
|---|---|---|---|---|---|---|
| 10.0.0.53 | 53 | TCP | open | 10.0.0.53 | ip |  |
| 140.82.114.4 | 443 | TCP | open | 140.82.114.4 | ip |  |
| 162.159.200.1 | 123 | UDP | open | 162.159.200.1 | ip |  |
| 203.0.113.25 | 587 | TCP | open | 203.0.113.25 | ip |  |
| 2606:2800:220:1::248 | 443 | TCP | open | 2606:2800:220:1::248 | ip |  |
| 34.117.59.81 | 443 | TCP | open | 34.117.59.81 | ip |  |
| api.example.com | 80 | TCP | open | 93.184.216.40 | http |  |
| example.com | 443 | TCP | closed | 93.184.216.34 | sni | curl |
| example.com | 443 | UDP | open | 142.250.80.46 | sni |  |
| fast.example.org | 443 | TCP | open | 151.101.1.69 | sni |  |
| late.example.io | 443 | TCP | open | 185.199.108.153 | dns |  |
| tcp.example.com | 8443 | TCP | open | 93.184.216.50 | dns |  |
| www.example.net | 443 | TCP | open | 151.101.65.140 | dns |  |

## Inbound

| Local port | Protocol | Result | Peers | Process |
|---|---|---|---|---|
| 8080 | TCP | open | 203.0.113.9 |  |

Notes: request rules by host name where the firewall supports it; cloud and CDN addresses change. "no reply" means the attempt was dropped silently, "refused" or "rejected" means something answered with a refusal, "reset" means the connection was cut after the client named the server (often a proxy or TLS filter).
