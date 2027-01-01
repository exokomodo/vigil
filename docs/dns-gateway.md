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
| `POST /dns-query/{profile_id}` | `Content-Type: application/dns-message` | Answers with the policy of the device whose secret profile this is, and records a `GatewayWitness` timestamp for it (see [section 3](#3-independent-network-witness-gatewaywitness)). Any other ID gets `404`. |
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

1. A moderator who may act for the user makes a profile for the device with `POST /api/v1/mod/devices/{device_id}/dns-profiles`, and rotates or revokes it on the same path. The answer has the secret address `/dns-query/dgw_...` once. Set it as the device's DNS-over-HTTPS resolver. The server keeps only a hash of it, so a lost address is rotated.
2. Each query to that address updates `last_dns_query_at` for the device. Queries to `/dns-query` are never attributed to a device, and a header that names one is ignored, because it proves nothing.
3. At every sweep the server compares `last_dns_query_at` with the device's heartbeats:
   - If the profile answered a query after a heartbeat of the device was overdue, the device is on and in use while Vigil on it does not report. All moderators of the user get a `GATEWAY_USED_WHILE_SILENT` alert at `HIGH_TAMPER`, once for each silence.
   - If the profile was made with `witness_grace_sec` and the device **continues sending heartbeats** while silent on the gateway for longer than that, `vigil-server` records a `GATEWAY_WITNESS_MISSING` (`HIGH_TAMPER`) event and alerts all moderators. A device that is offline, asleep, released, or in an approved travel window is not reported.

The profile ID in the URL is the only thing that identifies the device, because a DoH client sends nothing else. It is therefore 256 bits from the operating system's random source, and the gateway refuses to bind a device to any other ID. Anyone who has the address can still make the device look active, so keep it as secret as a password. [`server.md`](./architecture/server.md#dns-profiles-of-devices) has the details.

---

## 4. Honest OS Ceiling Reminder

Per Design 0001 Section 2.4, a standalone DNS gateway is **Tier 0 (`TIER_0_NETWORK_ONLY`)**: it can be bypassed on cellular data or external Wi-Fi unless paired with Tier 2 on-device enforcement (Supervised MDM on Apple, Device Owner on Android, or Standard-User + firewall daemon on Linux/macOS/Windows). Always pair the gateway with on-device clients for accountability devices.

---

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
