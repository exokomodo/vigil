# Vigil Self-Hosted DNS Gateway & Network Witness Guide (`CC0-1.0`)

This guide covers deploying Vigil's optional **Tier 0 / Defense-in-Depth Self-Hosted DNS Gateway** (`vigil-server::dns_gateway`) alongside on-device enforcement for home networks, routers, smart TVs, IoT devices, and roaming WireGuard DNS-only split tunnels.

---

## 1. Architecture & Filtering Pipeline

The DNS gateway compiled directly into `vigil-server` reuses `vigil-core` so network-layer filtering has **zero policy drift** from enrolled desktop and mobile agents:

Only a standard query with one question goes through these steps. Any other query is answered with an error (`FORMERR` or `NOTIMP`), and nothing is sent upstream.

1. **Layer 4 Anti-Bypass:** Blocks known third-party public DoH resolver domains (`dns.google`, `cloudflare-dns.com`, `dns.nextdns.io`, etc.), iCloud Private Relay canaries (`mask.icloud.com`, `mask-h2.icloud.com`) and the domain of the VPN in Opera (`sec-tunnel.com`) with `NXDOMAIN`.
2. **Policy & Compiled `lists.blk` Evaluation:** Evaluates explicit `domains.deny` / `domains.allow`, category blocks, and optional memory-mappable compiled binary blocklists (`BlocklistRef`, verified against `PolicyBundle.categories.list_bundle_sha256`).
3. **`SafeSearch` / Restricted Mode CNAME Rewriting:** Transparently rewrites `google.*`, `youtube.com`, `bing.com`, and `duckduckgo.com` queries to their strict/moderate SafeSearch endpoints via `SafeSearchMap`.
4. **CNAME Cloaking Defense:** Resolves allowed queries upstream and inspects every name that the answer leads to (the targets of `CNAME`, `HTTPS` and `SVCB` records) against policy and `lists.blk` before returning it. A packet that does not answer the query is not returned.
5. **RFC 9460 ECH Parameter Stripping:** Strips `SvcParamKey = 5` (`ech`) from `HTTPS` (Type 65) and `SVCB` (Type 64) records when `strip_ech_records = true`, preserving visible TLS 1.3 SNI for Layer 2 inspection.

---

## 2. Supported Transports

### 2.1 DNS-over-HTTPS (RFC 8484)

`vigil-server` exposes RFC 8484 DoH endpoints behind your TLS 1.3 reverse proxy (Caddy, Nginx, or Traefik):

| Method & Path | Format | Notes |
| --- | --- | --- |
| `POST /dns-query` | `Content-Type: application/dns-message` (raw wire bytes) | Uses the gateway's default policy profile. |
| `GET /dns-query?dns=<base64url>` | Unpadded RFC 4648 base64url DNS wire query | Uses the gateway's default policy profile. |
| `POST /dns-query/{profile_id}` | `Content-Type: application/dns-message` | Evaluates a named per-user or per-device profile and records `GatewayWitness` timestamps when bound to an enrolled device (see [section 3](#3-independent-network-witness-gatewaywitness)). |
| `GET /dns-query/{profile_id}?dns=<base64url>` | Unpadded base64url DNS wire query | Same per-profile evaluation and `GatewayWitness` tracking. |

All DoH responses return `Content-Type: application/dns-message` and `Cache-Control: no-store, max-age=0`.

**These paths need no sign-in, so anyone who can reach them can resolve names through your server.** `vigil-server` answers at most 3,000 queries a minute for one source address and refuses the rest with `429`. `--dns-queries-per-minute` changes the number, and `0` switches the resolver off. Behind a reverse proxy every query comes from the proxy's address, so the number is the total for everyone. It keeps the server from being overloaded or misused at a high rate, but it does not keep strangers out, and one busy stranger can use up the minute for your household.

If the server is reachable from the internet, let the proxy decide who may use the path:

- Not using the gateway: do not forward `/dns-query`.
- Using it at home only: allow `/dns-query` from your own network's addresses.
- Using it on the move: use the [WireGuard tunnel](#23-wireguard-dns-only-split-tunnel), or limit requests per client address in the proxy, which sees the real one.

### 2.2 DNS-over-TLS (RFC 7858)

`vigil_server::dns_gateway::handle_dot_stream` implements RFC 7858 2-byte big-endian length-prefixed framing over any `AsyncRead + AsyncWrite` stream (such as `tokio_rustls::TlsStream` listening on TCP port `853`), supporting sequential and pipelined queries on a single TLS session.

### 2.3 WireGuard DNS-Only Split Tunnel

For roaming devices or routers that cannot natively use authenticated DoH/DoT, `render_wireguard_dns_config` renders a declarative split-tunnel WireGuard client profile routing **only** the gateway DNS IP (`AllowedIPs = <gateway_dns_ip>/32` for IPv4 or `/128` for IPv6):

```ini
# Vigil Defense-in-Depth WireGuard DNS-Only Split-Tunnel Profile
[Interface]
PrivateKey = <CLIENT_PRIVATE_KEY>
Address = 10.77.0.2/32
DNS = 10.77.0.1
MTU = 1280

[Peer]
PublicKey = <SERVER_PUBLIC_KEY>
PresharedKey = <OPTIONAL_PRESHARED_KEY>
Endpoint = dns.vigil.example:51820
AllowedIPs = 10.77.0.1/32
PersistentKeepalive = 25
```

Because only DNS traffic traverses the WireGuard tunnel, full browsing bandwidth stays on the user's local ISP while every DNS query hits the self-hosted Vigil gateway.

---

## 3. Independent Network Witness (`GatewayWitness`)

Even when a protected device's OS daemon is running, a user on a home network might attempt to bypass the router/gateway DNS while remaining online. `GatewayWitness` acts as an independent cross-check:

1. Home-enrolled devices are registered in `SQLite` (`gateway_witness`) with a configurable `grace_sec` (e.g., `1800`–`3600` seconds).
2. Each query to `/dns-query/{profile_id}` updates `last_dns_query_at` when that profile is bound to a `device_id`. Queries to `/dns-query` are never attributed to a device, and a header that names one is ignored, because it proves nothing.
3. `GatewayWitness::sweep` compares `last_dns_query_at` against active device heartbeats in `devices`:
   - If a device is offline, asleep, unenrolled, or in an approved `travel_window`, no witness alert fires.
   - If a home-enrolled device **continues sending active heartbeats** while silent on the DNS gateway for more than `grace_sec`, `vigil-server` records a `GATEWAY_WITNESS_MISSING` (`HIGH_TAMPER`) telemetry event + `audit_log` entry and fans out alerts to **all assigned moderators** (primary + backup across Matrix, Signal, `ntfy`, Webhook, and SMTP).

The profile ID in the URL is the only thing that identifies the device, and whatever code registers the profile chooses it. A bound profile therefore needs a random ID that only its device knows: anyone who has the ID can make the device look active. The server does not check this. The shipped `vigil-server` registers no profiles and never runs the sweep, so it collects no such evidence today. Before the witness can be relied on, it needs a query that proves the device, such as a device-signed request.

---

## 4. Honest OS Ceiling Reminder

Per Design 0001 Section 2.4, a standalone DNS gateway is **Tier 0 (`TIER_0_NETWORK_ONLY`)**: it can be bypassed on cellular data or external Wi-Fi unless paired with Tier 2 on-device enforcement (Supervised MDM on Apple, Device Owner on Android, or Standard-User + firewall daemon on Linux/macOS/Windows). Always pair the gateway with on-device clients for accountability devices.

---

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
