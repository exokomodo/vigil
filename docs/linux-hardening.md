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

Create `/etc/vigil/daemon.env`, which the unit reads. systemd reads it as `root`, so nobody else needs access:

```sh
sudo install -d -m 0755 /etc/vigil
sudo install -m 0600 /dev/null /etc/vigil/daemon.env
sudo tee /etc/vigil/daemon.env > /dev/null <<'EOF'
VIGIL_SERVER_URL=https://vigil.example.org
VIGIL_MODERATOR_PK=<the Moderator's public key>
VIGIL_RELEASE_HOLDERS=<public keys of the other key holders, separated by commas>
VIGIL_ENROLLMENT_TOKEN=<enrollment token from the console>
EOF
```

Two of the key holders together, the Moderator included, can release the device. Name at least two others, so that a
lost key does not make the device impossible to release. Without any, it cannot be released until one is added. See
[Who can release a device](./architecture/trust-and-keys.md#who-can-release-a-device).

The enrollment token is read from the environment once, on the first start, without appearing on the daemon's
command line. The daemon then continues from `/var/lib/vigil`, so remove that line afterwards.

Key properties enforced by [`vigil-daemon.service`](../crates/vigil-daemon/templates/vigil-daemon.service):

- Runs as `_vigil` with minimal ambient capabilities (`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`) instead of full root.
- `Restart=always`, `RestartSec=2`, and `WatchdogSec=30` automatically recover from crashes, kills and a frozen process, and the daemon emits `DAEMON_KILLED_RESTARTED`. Only a release that enough key holders signed ends it for good.
- `ProtectSystem=strict`, `NoNewPrivileges=true`, `ProtectHome=true`, and `StateDirectoryMode=0700` isolate device identity keys and anti-rollback state in `/var/lib/vigil`.
- [`50-vigil-lockdown.rules`](../crates/vigil-daemon/templates/50-vigil-lockdown.rules) blocks non-root users from stopping, restarting, disabling or masking `vigil-daemon.service` and `nftables.service`, overriding NetworkManager DNS, or editing the system clock via `timedatectl`.

Reload and enable the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now nftables.service
sudo systemctl enable --now vigil-daemon.service
```

### After a Release

Once a release is reported, the daemon deletes the device's state, leaves the file `/var/lib/vigil/released` and exits. The unit stays enabled, but systemd skips it at every boot while that file is there without a `state.json`. `systemctl status vigil-daemon` then shows the unit as inactive, with an unmet start condition. A state that went missing without a release has no such file, so the service keeps failing where everybody can see it.

To enroll the computer again, put a new `VIGIL_ENROLLMENT_TOKEN` in `/etc/vigil/daemon.env` and remove the file:

```sh
sudo rm /var/lib/vigil/released
sudo systemctl start vigil-daemon.service
```

---

## 4. Point System DNS to `127.0.0.1` & Lock Browser DoH

### System Resolver

Configure `systemd-resolved` or `/etc/resolv.conf` so all system lookups hit `vigil-daemon`'s local enforcing DNS proxy (`127.0.0.1:53`), and make `/etc/resolv.conf` immutable (`chattr +i`) if desired:

```sh
printf "nameserver 127.0.0.1\noptions edns0\n" | sudo tee /etc/resolv.conf
sudo chattr +i /etc/resolv.conf
```

### Content Categories

`categories.deny` in a policy has an effect only with a compiled list that says which domains each category covers. Vigil ships no list. Without a digest in the policy, the denied categories block nothing.

1. **Compile the list** on the Moderator's machine from a text file with one domain per line. `*.example.test` covers `example.test` and everything below it, and `example.test` covers only that name. Use the category names that the policy denies:

   ```sh
   vigilctl compile-lists --input adult=adult.txt --input gambling=gambling.txt --out lists.blk
   ```

2. **Install the file** where the daemon looks for it. The Protected User should not be able to read it, because it names the sites to avoid, or to change it:

   ```sh
   sudo install -m 0640 -o root -g _vigil lists.blk /etc/vigil/lists.blk
   ```

   `vigil-daemon run --category-list <path>` reads another path.

3. **Put the digest in the policy**, raise `policy_version`, then sign and publish it. The digest is the `payload_sha256` that `compile-lists` printed. It is not the SHA-256 of the whole file, so `sha256sum` shows another value:

   ```toml
   [categories]
   deny = ["adult", "gambling"]
   list_bundle_sha256 = "<payload_sha256>"
   ```

To change the list, install the new file first and publish the new digest right after. The daemon keeps the old list in memory until the new policy arrives and needs no restart. If it restarts in between, it treats the new file as the wrong one.

**If the daemon has no list with that digest**, it blocks every site that the policy does not allow by name, except the `vigil-server` host, and reports `HIGH_TAMPER: FIREWALL_RULE_TAMPER` with the reason `blocklist_missing`. Time servers and software updates are blocked too. Once the right file is in place, the daemon picks it up within 15 seconds. Add the `vigil-server` host to `domains.allow`, so that an entry in the list cannot cut the daemon off from it. [platforms.md](./architecture/platforms.md#category-lists) has the exact rules.

### Managed Browser Policies

Install the bundled managed policies so that a browser cannot bypass the local DNS resolver with its own DNS-over-HTTPS, open private or guest windows, or turn SafeSearch off. They also turn off the Tor windows and VPN of Brave and the VPN of Vivaldi:

```sh
# Browsers built on Chromium. Each reads its own directory only.
while read -r kind dir; do
  sudo install -d -m 0755 "$dir/policies/managed"
  vigil-daemon print-templates --kind "$kind" | sudo tee "$dir/policies/managed/vigil.json"
done <<'LIST'
chromium /etc/chromium
chrome   /etc/opt/chrome
brave    /etc/brave
edge     /etc/opt/edge
vivaldi  /etc/vivaldi
opera    /etc/opt/opera
LIST

# Firefox
sudo install -d -m 0755 /etc/firefox/policies
vigil-daemon print-templates --kind firefox | sudo tee /etc/firefox/policies/policies.json
```

Verify inside browsers:

- Chromium, Chrome, Brave, Vivaldi and Edge: navigate to `chrome://policy` and confirm that every policy has the status `OK`, with `DnsOverHttpsMode = off`.
- Opera has no such page. Confirm in its settings that DNS-over-HTTPS is off and cannot be changed.
- Firefox: navigate to `about:policies` and confirm `DNSOverHTTPS.Enabled = false` (`Locked: true`) and `DisablePrivateBrowsing = true`.

---

## 5. Declarative `nftables` (`inet vigil`) & Drift Watchdog

`vigil-daemon` generates and atomically applies an exclusive `table inet vigil` ruleset that:

1. Exempts loopback (`lo`), the `_vigil` daemon UID, and the configured `vigil-server` control-plane endpoint, for traffic the host itself sends.
2. Rejects direct DNS (UDP/TCP port `53`), `DoT` (TCP port `853`) and DNS over QUIC (UDP port `853`), over IPv4 and IPv6.
3. Blocks known public `DoH` resolver addresses on ports `80/443/8443`, over both TCP and UDP. The IPv4 set covers Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS, Mullvad, ControlD and CleanBrowsing. The IPv6 set covers the same providers except OpenDNS.
4. Drops UDP/443 (`QUIC`) when `block_quic_for_monitored = true`, causing browsers to gracefully fall back to inspectable TCP TLS SNI.
5. Permits Moderator-allowlisted work VPN endpoints (`allowed_vpn_endpoints`) while blocking unauthorized VPN/Tor ports (`500`, `1194`, `1701`, `1723`, `4500`, `51820`, `9001`, `9030`, `9050`, `9150`).

**Forwarded traffic.** The same blocks apply to traffic the host routes for containers, virtual machines or a shared connection. Of the exemptions, only the approved VPN endpoints carry over. Two consequences for a host that runs such workloads:

- DNS to any other resolver is rejected, not redirected to the local proxy. Give containers and virtual machines a resolver on the host itself, for example by setting `--dns-bind` to an address they can reach.
- A service that is published from a container, or used by one container in another network, cannot use a blocked port such as `53`, `853` or `9001`.

**Bridged and macvlan guests are not covered.** The rules see traffic that the host sends or routes. A virtual machine or container that is attached straight to the local network does neither: its traffic crosses a bridge at the Ethernet layer, or leaves through a `macvlan` interface, and the `inet vigil` table does not filter it. To the network it is a separate device, so treat it as one:

- Keep the Protected User from creating such guests. That is the reason for removing the `docker` and `libvirt` groups in section 1.
- Prefer a routed or NAT network for the guests that are needed. Their traffic then passes the `forward` chain.
- Where a guest has to be bridged, run `vigil-daemon` inside it or filter it at the router.

One exception should not be relied on. If the `br_netfilter` module is loaded and its `bridge-nf-call-iptables` and `bridge-nf-call-ip6tables` settings are `1`, the kernel also passes bridged traffic through the `forward` chain, and the blocks and consequences above apply to it. Some container software loads that module. It has no effect on `macvlan`.

Vigil does not add a `bridge` table of its own. The daemon cannot tell which bridge port leads to the outside, so such a table would also cut off a DNS server that runs in a bridged guest, along with everything on the network that uses it.

**`DoH` by address and by name.** The address sets are fixed lists and cannot name every resolver. The second control is the DNS proxy, which answers `NXDOMAIN` for the `DoH` hostnames of each provider above, over either address family. It applies only to names looked up through the proxy, so it does not cover a client that connects to a resolver by address. The addresses and hostnames of each provider are kept together in [`antibypass.rs`](../crates/vigil-core/src/antibypass.rs).

If `table inet vigil` is ever flushed or altered out-of-band, `FirewallWatchdog::verify_and_reconcile` atomically re-applies the expected ruleset and dispatches a `HIGH_TAMPER: FIREWALL_RULE_TAMPER` alert to the Moderator. It checks before each heartbeat, and compares what the rules mean, not how they are written. For this it briefly loads a second table named `inet vigil_expected`, which filters nothing.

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
| Listed domain blocked | `dig @127.0.0.1 <domain in the list>` | `NXDOMAIN`, if the policy names a list |
| ECH stripped | `dig @127.0.0.1 example.com HTTPS` | `ech=` parameter absent |
| Daemon stop or disable denied | `systemctl stop vigil-daemon` and `systemctl disable vigil-daemon` | Polkit access denied |
| Clock edit denied | `timedatectl set-time "+7 days"` | Polkit auth required; if changed offline, `CLOCK_TAMPER` fails closed |
| Clean unenroll | Two key holders sign a release | `inet vigil` cleanly flushed, `CLEAN_UNENROLL` recorded, daemon exits |
| Release with one signature | Moderator signs alone | Refused by the server and the daemon |
