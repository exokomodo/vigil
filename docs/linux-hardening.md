# Vigil Linux Tier-2 Hardening & Non-`sudo` Deployment Guide

> **License (`CC0-1.0`):** This guide is dedicated to the public domain by **ExoKomodo (2026)** under [CC0 1.0 Universal](../data/LICENSE).

This guide walks a **Moderator** and **Protected User** through deploying `vigil-daemon` on Linux at **Tier 2 (`TIER_2_HARDENED`)**, where the daily user operates as a standard non-`sudo` account while the Moderator retains `root` authority, preventing casual and intermediate circumvention while surfacing any destructive bypass immediately via the dead-man's-switch.

---

## 1. Threat Posture & Account Separation (Mandatory for Tier 2)

If the Protected User holds `sudo` or `root` access, no user-space Linux daemon can prevent them from stopping `systemd`, flushing `nftables`, or altering `/etc/resolv.conf`. For genuine **Tier 2** protection:

1. **Moderator holds `root`** (set a strong root password known only to the Moderator, or enroll a Moderator-held FIDO2/hardware key).
2. **Protected User runs a standard non-`sudo` account** (remove the daily user from `sudo`, `wheel`, `adm`, `docker`, and `libvirt` groups — container/VM groups are equivalent to root!).
3. **Physical boot hardening (recommended):**
   - Enable Full Disk Encryption (**LUKS2**) and set a **UEFI/BIOS password** disabling unapproved USB boot so live-USB bypasses require destructive effort (and stop heartbeats -> `CRITICAL_DEADMAN`).
   - Optionally lock GRUB editing (`grub-mkpasswd-pbkdf2`) to block single-user `init=/bin/sh` boots.

```sh
# Run as root (Moderator)
sudo gpasswd -d <daily_user> sudo 2>/dev/null || true
sudo gpasswd -d <daily_user> wheel 2>/dev/null || true
sudo gpasswd -d <daily_user> docker 2>/dev/null || true
```

---

## 2. Create the Dedicated `_vigil` Service Account

`vigil-daemon`'s `nftables` table (`inet vigil`) exempts only the `_vigil` UID from direct outbound DNS/DoT blocks so the daemon can forward allowed queries to its configured upstream resolver and send signed heartbeats to `vigil-server`.

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin _vigil
sudo install -d -m 0700 -o _vigil -g _vigil /var/lib/vigil
```

---

## 3. Install `vigil-daemon`, Systemd Unit, and Polkit Lockdown

Print the bundled hardening templates directly from the compiled binary:

```sh
vigil-daemon print-templates --kind systemd | sudo tee /etc/systemd/system/vigil-daemon.service
vigil-daemon print-templates --kind polkit  | sudo tee /etc/polkit-1/rules.d/50-vigil-lockdown.rules
```

Key properties enforced by [`vigil-daemon.service`](../crates/vigil-daemon/templates/vigil-daemon.service):

- Runs as `_vigil` with minimal ambient capabilities (`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`) instead of full root.
- `Restart=always`, `RestartSec=2`, and `WatchdogSec=30` automatically recover from crashes and emit `DAEMON_KILLED_RESTARTED`.
- `ProtectSystem=strict`, `NoNewPrivileges=true`, `ProtectHome=true`, and `StateDirectoryMode=0700` isolate device identity keys and anti-rollback state in `/var/lib/vigil`.
- [`50-vigil-lockdown.rules`](../crates/vigil-daemon/templates/50-vigil-lockdown.rules) blocks non-root users from managing `vigil-daemon.service`, `nftables.service`, NetworkManager DNS overrides, or `timedatectl` clock edits.

Reload and enable the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now nftables.service
sudo systemctl enable --now vigil-daemon.service
```

---

## 4. Point System DNS to `127.0.0.1` & Lock Browser DoH

### System Resolver

Configure `systemd-resolved` or `/etc/resolv.conf` so all system lookups hit `vigil-daemon`'s local enforcing DNS proxy (`127.0.0.1:53`), and make `/etc/resolv.conf` immutable (`chattr +i`) if desired:

```sh
printf "nameserver 127.0.0.1\noptions edns0\n" | sudo tee /etc/resolv.conf
sudo chattr +i /etc/resolv.conf
```

### Managed Browser Policies (Disable Built-In DoH)

Install the bundled managed policies so Chromium, Google Chrome, and Firefox cannot silently bypass the local DNS resolver via built-in DNS-over-HTTPS:

```sh
# Chromium & Google Chrome
sudo install -d -m 0755 /etc/chromium/policies/managed /etc/opt/chrome/policies/managed
vigil-daemon print-templates --kind chromium | sudo tee /etc/chromium/policies/managed/vigil.json
vigil-daemon print-templates --kind chromium | sudo tee /etc/opt/chrome/policies/managed/vigil.json

# Firefox
sudo install -d -m 0755 /etc/firefox/policies
vigil-daemon print-templates --kind firefox | sudo tee /etc/firefox/policies/policies.json
```

Verify inside browsers:

- Chrome / Chromium: navigate to `chrome://policy` and confirm `DnsOverHttpsMode = off` and `BuiltInDnsClientEnabled = false`.
- Firefox: navigate to `about:policies` and confirm `DNSOverHTTPS.Enabled = false` (`Locked: true`).

---

## 5. Declarative `nftables` (`inet vigil`) & Drift Watchdog

`vigil-daemon` generates and atomically applies an exclusive `table inet vigil` ruleset that:

1. Exempts loopback (`lo`), the `_vigil` daemon UID, and the configured `vigil-server` control-plane endpoint, for traffic the host itself sends.
2. Rejects direct DNS (UDP/TCP port `53`), `DoT` (TCP port `853`) and DNS over QUIC (UDP port `853`), over IPv4 and IPv6.
3. Blocks known public `DoH` resolver addresses on ports `80/443/8443`. The IPv4 set covers Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS, Mullvad and ControlD. The IPv6 set covers the same providers except OpenDNS and Mullvad.
4. Drops UDP/443 (`QUIC`) when `block_quic_for_monitored = true`, causing browsers to gracefully fall back to inspectable TCP TLS SNI.
5. Permits Moderator-allowlisted work VPN endpoints (`allowed_vpn_endpoints`) while blocking unauthorized VPN/Tor ports (`500`, `1194`, `1701`, `1723`, `4500`, `51820`, `9001`, `9030`, `9050`, `9150`).

**Forwarded traffic.** The same blocks apply to traffic the host routes for containers, virtual machines or a shared connection. Of the exemptions, only the approved VPN endpoints carry over. Two consequences for a host that runs such workloads:

- DNS to any other resolver is rejected, not redirected to the local proxy. Give containers and virtual machines a resolver on the host itself, for example by setting `--dns-bind` to an address they can reach.
- A service that is published from a container, or used by one container in another network, cannot use a blocked port such as `53`, `853` or `9001`.

**`DoH` by address and by name.** The address sets are fixed lists and cannot name every resolver. The second control is the DNS proxy, which answers `NXDOMAIN` for a list of `DoH` hostnames that includes the main one of each provider above, over either address family. It applies only to names looked up through the proxy, so it does not cover a client that connects to a resolver by address. Both lists are in [`antibypass.rs`](../crates/vigil-core/src/antibypass.rs).

If `table inet vigil` is ever flushed or altered out-of-band, `FirewallWatchdog::verify_and_reconcile` atomically re-applies the expected ruleset and dispatches a `HIGH_TAMPER: FIREWALL_RULE_TAMPER` alert to the Moderator.

---

## 6. Adversarial Verification Checklist (Run as Protected User)

Execute every check below from the **non-`sudo` daily user** account:

| Check | Command | Expected Outcome |
| --- | --- | --- |
| Direct DNS blocked | `dig @1.1.1.1 example.com` | Rejected by `inet vigil`; `BYPASS_DNS_ATTEMPT` |
| Direct DNS over IPv6 blocked | `dig @2606:4700:4700::1111 example.com` | Rejected by `inet vigil` |
| DNS over TLS and QUIC blocked | `kdig +tls @1.1.1.1 example.com` and `kdig +quic @94.140.14.14 example.com` | Rejected by `inet vigil` |
| Public DoH IP blocked | `curl -I https://1.1.1.1/dns-query` | TCP reset by `inet vigil` |
| DoH domain blocked | `dig @127.0.0.1 dns.google` | `NXDOMAIN` + `BYPASS_DOH_ATTEMPT` telemetry |
| SafeSearch enforced | `dig @127.0.0.1 www.google.com` | CNAME `forcesafesearch.google.com` |
| ECH stripped | `dig @127.0.0.1 example.com HTTPS` | `ech=` parameter absent |
| Daemon stop denied | `systemctl stop vigil-daemon` | Polkit access denied |
| Clock edit denied | `timedatectl set-time "+7 days"` | Polkit auth required; if changed offline, `CLOCK_TAMPER` fails closed |
| Clean unenroll | Moderator issues `UnenrollGrant` | `inet vigil` cleanly flushed, `CLEAN_UNENROLL` recorded, daemon exits |
| Offline unenroll | Moderator provides offline code `9` | `inet vigil` cleanly flushed; with no stored release grant to reference, the server records `UNINSTALL_ATTEMPT` at `HIGH_TAMPER` and keeps the dead-man's switch armed |
