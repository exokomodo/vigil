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

Vigil checks this and tells the Moderator if somebody still has these rights. If the rules of `sudo` have something that Vigil cannot read or does not understand, the console says that Vigil could not check, and shows the tier as "Standard", also after these steps. [What counts as unknown](./architecture/platforms.md#the-helper-that-checks-administrator-rights) has the list.

---

## 2. Install the Daemon

### By opening the package

No command is needed on the desktops in the table below. You need the password of an administrator, once for this and
once for the setup. The `.deb` for Debian and Ubuntu comes with a
[release](https://github.com/exokomodo/vigil/releases) after 0.2.0. The `.rpm` for Fedora is no download yet: somebody
has to [build it](#with-the-fedora-package). Put the package on the user's computer, for example into **Downloads**.

1. Open the folder and double-click the package, a file that ends in `.deb` or `.rpm`. The program for installing
   software opens. The first time, it can take half a minute.
2. Press **Install**. The desktop asks for the password of an administrator in a window of its own.
3. Open **Set Up Vigil** in the list of apps. It says what to do next. **Installing filters and reports nothing yet**:
   the computer joins only when you [open the file from the console](#set-up-with-the-file-from-the-console) and say that
   the keys are right. The browsers do get [their settings](#managed-browser-policies) at once.

The desktop warns that the package is untrusted or potentially unsafe, because it is not signed and does not come from the
system's own collection. So take it only from the release or from somebody you trust. An administrator can compare it
with the release's `SHA256SUMS`.

Tried on 30 December 2026 in virtual machines, each with its default desktop. The user's account had no administrator
rights, and the password was that of `root`. On Ubuntu and Fedora it also worked in the account of an administrator:

| System | What you see |
| --- | --- |
| Debian 13, GNOME 48 | The program **Software**. After installing, its **Open** button opens **Set Up Vigil** too |
| Ubuntu 26.04 | The **App Center**. It asks once more whether you are sure. Afterwards there is no button to open anything, so use the list of apps |
| Fedora 45, GNOME 51 | The program **Software**. The first time it may ask about third-party repositories, which Vigil does not need: choose **Ignore**. Afterwards it offers only **Uninstall…**, so use the list of apps |

Other systems and desktops were not tried, and neither was Ubuntu 24.04. If yours does not open the package, use the
commands for your system below. After the setup, continue with the [content categories](#content-categories).

### With the Debian package

On Debian and Ubuntu, a [release](https://github.com/exokomodo/vigil/releases) after 0.2.0 comes with
`vigil-daemon_<version>_amd64.deb`. For another architecture, or an unreleased version, build one with
`make build/deb`. The package is not signed, so compare it with the release's `SHA256SUMS`.

```sh
sudo apt install ./vigil-daemon_<version>_amd64.deb
sudo vigil-daemon set-up setup.vigil
```

`setup.vigil` is the file that the console saves under **Add a Person or a Device**.
[Set up with the file from the console](#set-up-with-the-file-from-the-console) says what the second command does. The
package and that command do what sections 2 and 3, the [system resolver](#system-resolver) and the browser part of
section 4 describe by hand. So continue with the [content categories](#content-categories). What the package installs:

| Path | Contents |
| --- | --- |
| `/usr/bin/vigil-daemon`, `/usr/bin/vigilctl` | The programs |
| `/usr/lib/systemd/system/vigil-daemon.service` | The unit. It is not enabled or started until you do so |
| `vigil-rules.service` beside it | Loads the firewall rules of the saved policy [before the network is set up](./architecture/platforms.md#rules-before-the-network). It starts with the daemon, so do not enable it |
| `/usr/libexec/vigil-closer`, `vigil-closer.socket` and `vigil-closer@.service` beside the unit above | [A helper that can end programs](./architecture/platforms.md#the-helper-that-ends-programs). The daemon [closes apps](./architecture/platforms.md#closing-apps-on-linux) with it. Its socket starts and stops with the daemon, so do not enable it |
| `/usr/libexec/vigil-rights-check`, with a `.socket` and a `@.service` unit of the same name | [A helper that checks who has administrator rights](./architecture/platforms.md#the-helper-that-checks-administrator-rights). The [protection tier](./architecture/platforms.md#protection-tiers) needs it where `sudo` is installed. Do not enable its socket either |
| `/usr/share/polkit-1/rules.d/50-vigil-lockdown.rules` | The Polkit rule. It needs Polkit 0.106 or later, which Ubuntu 22.04 does not have |
| `/usr/share/gnome-shell/extensions/vigil-foreground@exokomodo.com` | An extension for [screen time in GNOME](#screen-time-in-a-wayland-session). It is off until a user turns it on |
| `/usr/libexec/vigil-set-up-window`, and `com.exokomodo.vigil.set-up` with the endings `.desktop`, `.svg` and `.xml` | The window for [the file from the console](#set-up-with-the-file-from-the-console), its entry **Set Up Vigil** in the list of apps, and what binds files that end in `.vigil` to it |
| `/etc/vigil/daemon.env` | The settings, readable by `root` only. Created once and never replaced |
| `/etc/vigil/enrolled-device.json` | Which device this is and the key of its server, readable by `root` only. Written by `root` after the computer joined |
| `/var/lib/vigil` | The device's key and unsent reports, readable by `_vigil` only |
| `policies/managed/vigil.json` below the directories of Chromium, Chrome, Brave, Edge, Vivaldi, Opera, Whale and Chromium from Flatpak in [section 4](#managed-browser-policies) | Browser policies. `dpkg` asks before it replaces a file that differs |
| `/etc/<name>/policies/policies.json` for Firefox, LibreWolf, Zen, Waterfox and Floorp, and the file for Firefox from Flatpak | Browser policies. A file that is exactly what an earlier version of Vigil wrote is replaced. Any other one is left alone, also one behind a link, and the package says so. Merge the policies in `/usr/share/vigil-daemon/firefox-policies.json` into it |

**Upgrading** restarts the daemon and keeps the settings and the device. The Moderator sees a
`DAEMON_KILLED_RESTARTED` event, as after any restart.

**Removing the package is not a release.** `root` can always do it, and Vigil does not try to prevent it. It is not
quiet either: the daemon stops reporting, so the dead-man's switch tells the Moderator. What happens to an enrolled
device:

- `apt remove` keeps the device, the settings and the browser policies. The firewall rules stay in the kernel until
  the computer restarts. Installing the package again continues as the same device, without further steps.
- `apt purge` keeps the device, its settings and the policies of the Firefox browsers as well, against the habit of purging
  everything. They hold the device's identity and reports that the server may not have yet. `dpkg` itself deletes the
  policies of the Chromium browsers.
- After a [release that enough key holders signed](./architecture/trust-and-keys.md#release) the daemon has
  deleted its device, and the unit has [restored the system](#7-after-a-release). Purging then deletes the settings and
  the Polkit rule. The record of the release in `/var/log/vigil-releases.jsonl` stays.
- The `_vigil` account always stays. The firewall rules exempt its number, which a later account could otherwise get.

**Moving from an installation by hand.** Delete `/etc/systemd/system/vigil-daemon.service`, which would override the
packaged unit and start the old binary, along with `/usr/local/bin/vigil-daemon`. If they are there, delete
`vigil-rules.service` and the units of `vigil-closer` and `vigil-rights-check` in the same directory and these two programs in `/usr/local/libexec` too. Then run
`sudo systemctl daemon-reload`, `sudo systemctl reenable vigil-daemon.service` and
`sudo systemctl restart vigil-daemon.service`. The device and `/etc/vigil/daemon.env` carry over.

### Set up with the file from the console

The Moderator makes the file in the console, under **Add a Person or a Device**, and brings it to the computer. **It
holds an enrollment token**, which works for one device and for 30 minutes. Until then, whoever has it can add a device
to the user's record, so carry it on a USB stick and do not send it through a chat.

**Open the file** on the computer, for example with a double click. The package has a window for it, which asks for the
password of an administrator and then starts the command below. Nothing in the file is run. Keep the file on the stick or
in the home folder: the administrator's account may not be able to read a folder on a phone or in the network.

In virtual machines, a double click opened a terminal window on GNOME and Plasma 6.3 with Debian 13, and on the default
desktops of Ubuntu 26.04 and Fedora 45, and the desktop asked for the password of the administrator. On Debian with
GNOME the whole setup went through. On the others, nothing after the question about the keys was tried. Other desktops
were not tried. On Ubuntu 24.04 the window says "Not authorized" to a right password if the desktop has no window of its
own that asks for passwords, as with sway. `pkexec` of that system does that with every program. If the window does not
work or does not open, an administrator runs this in the folder with the file. As `root`, leave out `sudo`:

```sh
sudo vigil-daemon set-up setup.vigil
```

1. It shows the server, the name of the computer and every key, and changes nothing until you type `yes`. **Compare the
   keys with the copies that their owners saved.** The computer will trust them, and the file came from the server.
2. It writes the settings to `/etc/vigil/daemon.env`, starts the daemon now and at every start of the computer, and waits
   until it joined. The token is never on a command line or in the log.
3. It empties the file and takes the token out of the settings. Delete every other copy of the file.
4. Once the daemon answers lookups, it changes the [system resolver](#system-resolver) as described there.

If the computer does not join within a minute, the daemon is stopped again, the token is taken out of the settings, and
the lookups stay as they were. Your file stays too, so delete it if you do not try again. If the computer joined but the
daemon does not answer lookups, the resolver is not changed and websites may not open. Then look at the log, and
continue with the system resolver by hand. The command refuses a computer that joined already, so it cannot give it
another server or other keys.

What stays to be done by hand: [taking away the user's administrator rights](#1-threat-posture--account-separation-mandatory-for-tier-2),
restarting the browsers, and publishing rules.

### With the Arch Linux package

There is no download, and the package is not in the AUR. Build it on a computer that runs Arch Linux, with Rust,
Node.js and `base-devel`:

```sh
make build/arch
sudo pacman -U target/arch/vigil-daemon-<version>-1-x86_64.pkg.tar.zst
sudo vigil-daemon set-up setup.vigil
```

It installs the same files as [the Debian package](#with-the-debian-package) and keeps the same promises: it neither
enrolls nor starts anything by itself, an upgrade restarts the daemon, and removing it does not release the device.
Install `polkit` too, if it is missing, or the rule that keeps ordinary users from stopping the service does nothing.
These points differ:

- **Policies of the Chromium browsers on an upgrade.** `pacman` does not ask. It replaces a file that nobody changed. A
  changed one stays, and the new one is put beside it as `vigil.json.pacnew`. Chromium reads every file in that
  directory, and takes a setting that both have from the `.pacnew` file. So merge the two and delete the second. A
  policy that you deleted comes back, except after a release.
- **Removing.** There is no `purge`. As long as the device is not released, `sudo pacman -R vigil-daemon` keeps it, its
  settings and all browser policies. After a release, or before anything was enrolled, it does what `apt purge` does. A
  changed policy of a Chromium browser then stays as `vigil.json.pacsave`, which Chromium still reads. Settings that you
  filled in before any enrollment stay as `/etc/vigil/daemon.env.pacsave`, which can hold an enrollment token. Delete
  both when you do not need them.
- **Licences** are in `/usr/share/licenses/vigil-daemon`.

### With the Fedora package

There is no download. Build it on a computer that runs Fedora, with Rust, Node.js, `gcc`, `make` and `rpm-build`:

```sh
make build/rpm
sudo dnf install ./target/rpm/vigil-daemon-<version>-1.x86_64.rpm
sudo vigil-daemon set-up setup.vigil
```

The package is not signed, so `dnf` says that it skipped a check, and `rpm --install` refuses it. It installs the same
files as [the Debian package](#with-the-debian-package) and keeps the same promises: it neither enrolls nor starts
anything by itself, an upgrade restarts the daemon, and removing it does not release the device. These points differ:

- **SELinux** stays on. Vigil needs no setting, no exception and no policy for it.
  [What was tried](./architecture/platforms.md#selinux) was a system with Fedora's own policy.
- **`systemd-resolved`** answers the lookups of most programs on Fedora. Follow the [steps for the resolver](#system-resolver)
  as they are, with `chattr +i`, or NetworkManager can write the file again. `systemd-resolved` then asks the daemon. It
  still lists the DNS server of the network in `resolvectl dns`, but the firewall rules reject what it sends there.
  Between the start of the daemon and these steps, no name can be looked up.
- **Policies of the Chromium browsers on an upgrade.** `dnf` does not ask. It replaces a file that nobody changed. A
  changed one stays, and the new one is put beside it as `vigil.json.rpmnew`. Chromium reads every file in that
  directory, and takes a setting that both have from the `.rpmnew` file. So merge the two and delete the second. A
  policy that you deleted comes back, except after a release.
- **Removing.** There is no `purge`. As long as the device is not released, `sudo dnf remove vigil-daemon` keeps it, its
  settings and all browser policies. After a release, or before anything was enrolled, it does what `apt purge` does. A
  changed policy of a Chromium browser then stays as `vigil.json.rpmsave`, which Chromium still reads. Settings that you
  filled in before any enrollment stay as `/etc/vigil/daemon.env.rpmsave`, which can hold an enrollment token. Delete
  both when you do not need them. `dnf` says `remove failed: No such file or directory` for policies that are already
  gone or that it has to leave. That is harmless.
- **`rpm --verify vigil-daemon`** does not check the settings and the policies of the Firefox browsers, because they do
  not belong to the package. After a release it lists the browser policies as missing.
- **Licences** are in `/usr/share/licenses/vigil-daemon`.

### By hand

The unit expects the program at `/usr/local/bin/vigil-daemon`, and the helper that can end programs at
`/usr/local/libexec/vigil-closer`. The one that checks administrator rights belongs at `/usr/local/libexec/vigil-rights-check`. Without it, a computer with `sudo` stays at the standard tier. The daemon closes apps with `vigil-closer` that a strict limit denies. Without that program and its two units, the console says for a policy with strict limits that a part of Vigil is missing. Create the service account and its state directory.
`vigil-daemon`'s `nftables` table (`inet vigil`) exempts only the `_vigil` UID from direct outbound DNS/DoT blocks so the daemon can forward allowed queries to its configured upstream resolver and send signed heartbeats to `vigil-server`.

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin _vigil
sudo install -d -m 0700 -o _vigil -g _vigil /var/lib/vigil
```

---

## 3. Install the Systemd Unit and Polkit Lockdown

The package has done this already, except for filling in the settings.

Print the bundled hardening templates directly from the compiled binary:

```sh
vigil-daemon print-templates --kind systemd | sudo tee /etc/systemd/system/vigil-daemon.service
vigil-daemon print-templates --kind rules-service | sudo tee /etc/systemd/system/vigil-rules.service
vigil-daemon print-templates --kind closer-socket  | sudo tee /etc/systemd/system/vigil-closer.socket
vigil-daemon print-templates --kind closer-service | sudo tee /etc/systemd/system/vigil-closer@.service
vigil-daemon print-templates --kind rights-check-socket  | sudo tee /etc/systemd/system/vigil-rights-check.socket
vigil-daemon print-templates --kind rights-check-service | sudo tee /etc/systemd/system/vigil-rights-check@.service
vigil-daemon print-templates --kind polkit  | sudo tee /etc/polkit-1/rules.d/50-vigil-lockdown.rules
```

The Moderator gets these settings from the console, under **Add a Person or a Device**, with the token filled in. It is
valid for 30 minutes and for one device.
[`vigil-daemon set-up`](#set-up-with-the-file-from-the-console) does the rest of this section, and the system resolver
in the next one, with the same settings.

Create `/etc/vigil/daemon.env`, which the unit reads. systemd reads it as `root`, so nobody else needs access:

```sh
sudo install -d -m 0755 /etc/vigil
sudo install -m 0600 /dev/null /etc/vigil/daemon.env
sudo tee /etc/vigil/daemon.env > /dev/null <<'EOF'
VIGIL_SERVER_URL=https://vigil.example.org
VIGIL_MODERATOR_PK=<the Moderator's public key>
VIGIL_RELEASE_HOLDERS=<public keys of the other key holders, separated by commas>
VIGIL_DEVICE_NAME="<name of this computer, for example Sam's computer 1>"
VIGIL_ENROLLMENT_TOKEN=<enrollment token from the console>
EOF
```

Two of the key holders together, the Moderator included, can release the device. Name at least two others, so that a
lost key does not make the device impossible to release. Without any, it cannot be released until one is added. See
[Who can release a device](./architecture/trust-and-keys.md#who-can-release-a-device).

`VIGIL_DEVICE_NAME` is what the console calls this computer. Give each one its own name, in double quotes. The user and
all their moderators see it. The daemon sends it once, when the computer joins, and never the hostname. Without the
line, the computer is called `linux-workstation`. A moderator can change the name later in the console, with **Rename**
under **Enrolled Devices**.

The enrollment token is read from the environment once, on the first start, without appearing on the daemon's
command line. The daemon then continues from `/var/lib/vigil`, so remove that line afterwards. If the setup does not
finish, the log says why and what to do next: `sudo journalctl -u vigil-daemon.service -g 'did not finish'`. Look for the first such message. The service keeps starting again, and what it says later is only that the token was used.

Key properties enforced by [`vigil-daemon.service`](../crates/vigil-daemon/templates/vigil-daemon.service):

- Runs as `_vigil` with minimal ambient capabilities (`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`) instead of full root. It may not end programs of other accounts. Only `vigil-closer` may, which has no other right.
- `Restart=always`, `RestartSec=2`, and `WatchdogSec=30` automatically recover from crashes, kills and a frozen process, and the daemon emits `DAEMON_KILLED_RESTARTED`. Only a release that enough key holders signed ends it for good.
- `TimeoutStopSec=15` keeps a daemon that is stuck from holding up a restart or a shutdown of the computer for long. One that works ends [as soon as it is told to](./architecture/platforms.md#restarts-and-closed-windows), and starts again with the computer.
- `vigil-rules.service` puts the firewall rules of the saved policy in force [before the network is set up](./architecture/platforms.md#rules-before-the-network). It needs no server. If it does not end within 10 seconds, systemd ends it, and the network comes up without it. `journalctl -b -u vigil-rules` says what it did.
- `ProtectSystem=strict`, `NoNewPrivileges=true`, `ProtectHome=true`, and `StateDirectoryMode=0700` isolate device identity keys and anti-rollback state in `/var/lib/vigil`.
- [`50-vigil-lockdown.rules`](../crates/vigil-daemon/templates/50-vigil-lockdown.rules) blocks non-root users from stopping, restarting, disabling or masking `vigil-daemon.service`, `vigil-rules.service`, the units of `vigil-closer` and `vigil-rights-check`, and `nftables.service`, overriding NetworkManager DNS, or editing the system clock via `timedatectl`.

Reload and enable the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now nftables.service
sudo systemctl enable --now vigil-daemon.service
```

---

## 4. Point System DNS to `127.0.0.1` & Lock Browser DoH

### System Resolver

Set `/etc/resolv.conf` so that all system lookups hit `vigil-daemon`'s local enforcing DNS proxy (`127.0.0.1:53`), and make the file immutable (`chattr +i`) if desired. The first command keeps the present file, or the link that it is, so that [a release](#7-after-a-release) can put it back:

```sh
sudo mv --no-clobber /etc/resolv.conf /etc/vigil/resolv.conf.before
printf "nameserver 127.0.0.1\noptions edns0\n" | sudo tee /etc/resolv.conf
sudo chattr +i /etc/resolv.conf
```

Vigil itself changes no other DNS setting. If you set the DNS server in another place instead, such as `systemd-resolved` or NetworkManager, write down what was there. [After a release](#7-after-a-release) Vigil finds that setting and says how to undo it, but does not change it.

### Content Categories

`categories.deny` in a policy has an effect only with a compiled list that says which domains each category covers. Without a digest in the policy, the denied categories block nothing, and the console names them as "not blocked" to the Moderator and the user.

1. **Get the list** on the Moderator's machine. This downloads a recommended list for each category that the policy denies, checks them, and compiles them into one. It also writes the next version of the policy with the digest of the list, so step 2 is only reading and signing:

   ```sh
   vigilctl fetch-lists --policy policy.toml --policy-out policy-next.json --out lists.blk
   ```

   `vigilctl block-choices` says in plain words what a policy can block. `vigilctl init-policy --block gambling` writes a starter policy that also blocks gambling and sports betting. `vigilctl block gambling --policy policy.toml --out policy-new.toml` adds it to a policy that you have already. [Which lists these are](#recommended-lists) is below. To make a list of your own, use a text file with one domain per line. `*.example.test` covers `example.test` and everything below it, and `example.test` covers only that name:

   ```sh
   vigilctl compile-lists --input adult=adult.txt --input gambling=gambling.txt --out lists.blk
   ```

   It leaves out [places to get help](#recommended-lists) and names them in `help_sites_kept_open`. It refuses a rule such as `*.org` that would block one of them.

2. **Put the digest in the policy**, raise `policy_version`, give it a new `policy_id` and sign it. `fetch-lists` has done all but the signing in `policy-next.json`. It leaves the end of the policy as it was, and says when that is. `--ttl-days 90` sets a new end, 90 days from now. For a list of your own, make these changes yourself. The server refuses a `policy_id` that it has seen. Use the `payload_sha256` that `compile-lists` printed. It is not the SHA-256 of the whole file, so `sha256sum` shows another value:

   ```toml
   [categories]
   deny = ["adult", "gambling"]
   list_bundle_sha256 = "<payload_sha256>"
   ```

   Sign it with `--category-list lists.blk`. `vigilctl sign-policy` then warns about every denied category that has no sites in the list, and if the digest is that of another list:

   ```sh
   vigilctl sign-policy --policy policy-next.json --key moderator.key.json --category-list lists.blk \
     --out policy.signed.json
   ```

   Add `--replaces <the policy in force>` to see first, in plain words, what the new policy loosens and tightens. It takes the file you signed last time. `vigilctl compare-policies --old <file> --new <file>` prints the same without signing. Neither checks the signature of the old policy, so compare with your own copy.

3. **Publish both** in the console, under "Publish Signed Rules". Choose `policy.signed.json` and `lists.blk`. The page says what the rules contain and refuses a list that they do not name. Without the console, upload the list and then the policy. `$TOKEN` is the Moderator's session token:

   ```sh
   curl -fsS "$VIGIL/api/v1/mod/users/$USER_ID/category-lists" -H "Authorization: Bearer $TOKEN" \
     --data-binary @lists.blk
   curl -fsS "$VIGIL/api/v1/mod/policies" -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' --data-binary @policy.signed.json
   ```

   The devices fetch the list from the server. They use it only if its digest is the one in the signed policy, so the server cannot give them another. Behind nginx, `client_max_body_size` has to allow the size, as in [self-hosting.md](./self-hosting.md#nginx).

To change the list, do the same again. **A new policy waits until its list is on the device.** Until then the old policy and its list stay in force, and the console shows that the device has the old version. If the list cannot be fetched twice in a row, for example because nobody uploaded it, the device reports `FIREWALL_RULE_TAMPER` with the problem `not_delivered`, again every day, and goes on trying once a minute.

**Without the server**, copy the file to the device instead. The Protected User should not be able to read it, because it names the sites to avoid, or to change it. `vigil-daemon run --category-list <path>` reads another path:

```sh
sudo install -m 0640 -o root -g _vigil lists.blk /etc/vigil/lists.blk
```

**If the daemon has no older policy to go by, or the list of the one in force is gone**, it blocks every site that the policy does not allow by name, except the `vigil-server` host and [places to get help](#recommended-lists), and reports `HIGH_TAMPER: FIREWALL_RULE_TAMPER` with the reason `blocklist_missing`. Time servers and software updates are blocked too. Once the right file is in place, the daemon picks it up within 15 seconds. Add the `vigil-server` host to `domains.allow`, so that an entry in the list cannot cut the daemon off from it. [platforms.md](./architecture/platforms.md#category-lists) has the exact rules.

#### Recommended lists

| Category | List | Sites (December 2026) | Licence |
| --- | --- | --- | --- |
| `adult`, `explicit-video` | [OISD NSFW](https://oisd.nl) | about 506,000 | GPL-3.0 |
| `gambling`, sports betting included | [HaGeZi gambling, mini](https://github.com/hagezi/dns-blocklists) | about 78,000 | GPL-3.0 |
| `proxy-bypass`, `anonymizer` | [HaGeZi DoH/VPN/Tor/proxy bypass](https://github.com/hagezi/dns-blocklists) | about 15,000 | GPL-3.0 |
| `search-engines` | [Vigil's own list](../data/search-engines.txt) | about 100 | CC0-1.0 |
| `ai-companions` | [Vigil's own list](../data/ai-companions.txt) | about 70 | CC0-1.0 |
| `ai-assistants` | [Vigil's own list](../data/ai-assistants.txt) | about 15 | CC0-1.0 |
| `ai-coding-tools` | [Vigil's own list](../data/ai-coding-tools.txt) | 4 | CC0-1.0 |
| `dating` | [ShadowWhisperer Dating](https://github.com/ShadowWhisperer/BlockLists) | about 1,500 | Unlicense |
| `dating`, together with the one above | [Vigil's own list](../data/dating.txt) | about 90 | CC0-1.0 |
| `social-networks` | [HaGeZi Social Networks](https://github.com/hagezi/dns-blocklists#social) | about 8,300 | GPL-3.0 |
| `high-risk-trading` | [Vigil's own list](../data/high-risk-trading.txt) | about 160 | CC0-1.0 |
| `alcohol` | [Vigil's own list](../data/alcohol.txt) | about 175 | CC0-1.0 |

The maintainers of the HaGeZi and OISD lists change them every day or nearly so. A new site is blocked only after the Moderator has fetched, signed and published a new list, so do that regularly, for example once a month. The console shows the ally and the user when the list in use was uploaded, and marks it as old after 60 days. `lists.blk.sources.json`, written beside the list, says what is in it and how old it is.

- **A list that looks broken is refused** and the old files are left alone: one that is much too short, lacks well-known sites of its category, or blocks everyday sites such as a bank or a sports news page. Two exceptions are named in the file: the list for `social-networks` may block `reddit.com`, and the one for `high-risk-trading` may block `coinbase.com`. Every other list that does so is refused.
- **Places to get help stay open**: core crisis, suicide-prevention, abuse, eating-disorder and acute addiction helplines and recovery fellowships. `help_sites_kept_open` names those that a list would have blocked. [`data/list-sources.toml`](../data/list-sources.toml) has all of them. Broader health portals, sex education sites and recovery forums are not kept open automatically; an ally can allow any of them per profile in `domains.allow`. A list made before a place was added can still block it, until you make the list again. An entry in `domains.deny` blocks such a place all the same, and `vigilctl sign-policy` warns about it. In `domains.deny` and `domains.allow` too, `example.test` covers only that name, and `*.example.test` everything below it as well.
- **`proxy-bypass` blocks VPN services**, some of which people use for work. Allow such a site by name in `domains.allow`.
- **The lists do not cover** apps, sites that nobody has added yet, or adult content and betting on sites that are mostly about something else. [What blocking gambling covers](./architecture/platforms.md#what-blocking-gambling-covers) has the details, and what to use beside Vigil.
- **`search-engines` leaves Google and DuckDuckGo open**, because Vigil can force their SafeSearch. To keep another engine, name it in `domains.allow`, for example `www.bing.com`, for which `safesearch.bing` forces it too. Vigil cannot force SafeSearch for the others on the list, and `vigilctl sign-policy` warns when the policy opens one. To block one of the first two, name it in `domains.deny`. The `strict` starter profile denies this category.
- **AI tools are three categories.** `ai-companions` has AI partners, tools for explicit content, and assistants whose published rules do not forbid explicit content or could not be read, such as Grok, Le Chat and Kimi. Every starter profile denies it. `ai-assistants` has the ones whose rules forbid it, such as ChatGPT and Gemini. No starter profile denies it. Vigil read the rules and did not test the tools. `ai-coding-tools` has what coding tools and other programs connect to, such as `api.anthropic.com` for Claude Code. No starter profile denies it. To keep one tool, name it in `domains.allow`. That name is then open for every program on the computer. Read [what stops working and which names keep a tool](./architecture/platforms.md#what-blocking-ai-tools-covers).
- **`dating` is one category for dating and hook-ups**, because no list tells them apart. No starter profile denies it. To keep one site, name it in `domains.allow`, with the other names that it uses, for example `*.tinder.com` and `*.gotinder.com`.
- **`social-networks` closes more than feeds**, support groups on Reddit, Facebook and Mastodon included. Read [what it covers](./architecture/platforms.md#what-blocking-social-networks-covers) and ask the user first. No starter profile denies it.
- **`high-risk-trading` closes crypto exchanges completely**, and sites for forex, contracts for difference, binary options, meme coins and paid trading challenges. Money on such a site cannot be reached while it is blocked, so take it out first or agree on how to reach it. Banks, pensions and ordinary brokers stay open. Read [what it covers](./architecture/platforms.md#what-blocking-high-risk-trading-covers). No starter profile denies it.
- **`alcohol` closes well-known shops, delivery services, clubs and brands** for beer, wine and spirits, and sites about cocktails and bars. Groceries, restaurants and places to get help stay open. The list is short. Read [what it covers](./architecture/platforms.md#what-blocking-alcohol-covers). No starter profile denies it.
- **Other sources**: copy `data/list-sources.toml`, change it, and pass it with `--sources`. Only `https` addresses are fetched, except on the same machine.
- Vigil contains only its own lists, and does not relicense the others. If you pass a compiled list on to others, the licence of each list in it applies.

### Managed Browser Policies

The package installs these. By hand, install the bundled managed policies so that a browser cannot bypass the local DNS resolver with its own DNS-over-HTTPS or a proxy, open private or guest windows, or turn SafeSearch off. They also turn off the Tor windows and VPN of Brave and the VPN of Vivaldi and Firefox:

```sh
# Browsers built on Chromium. Each reads its own directory only. Ungoogled Chromium, Helium and
# Thorium read the one of Chromium.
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
whale    /etc/opt/whale
LIST

# Firefox and the browsers built on it. The file replaces the policies that came with the browser, which are
# kept beside it for the day that the device is released.
for kind in firefox librewolf zen waterfox floorp; do
  file="/etc/$kind/policies/policies.json"
  sudo install -d -m 0755 "/etc/$kind/policies"
  [ ! -e "$file" ] || sudo mv --no-clobber "$file" "$file.before-vigil"
  vigil-daemon print-templates --kind "$kind" | sudo tee "$file"
done

# The Flatpak packages of Chromium and Firefox, which do not see /etc. $(uname -m) is x86_64 or aarch64.
file="/var/lib/flatpak/extension/org.chromium.Chromium.Policy.vigil/$(uname -m)/1/policies/managed/vigil.json"
sudo install -d -m 0755 "${file%/*}"
vigil-daemon print-templates --kind chromium | sudo tee "$file"

file="/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/$(uname -m)/stable/policies/policies.json"
sudo install -d -m 0755 "${file%/*}"
[ ! -e "$file" ] || sudo mv --no-clobber "$file" "$file.before-vigil"
vigil-daemon print-templates --kind firefox | sudo tee "$file"
```

**A search engine for the address bar.** If the policy denies `search-engines`, a browser whose own search engine is on that list can no longer search from its address bar. To set one, add `--search-engine duckduckgo` or `--search-engine google` to the `print-templates` commands above and run them again, also when the package installed the files. An upgrade of the package leaves them alone. If the packaged policies have changed as well, dpkg asks which to keep for the Chromium browsers, and it is best to run the commands once more. In the Chromium browsers the user cannot change it, and the address bar shows no suggestions from the search engine. In Firefox it is only the default: the user can choose another, and `search-engines` still blocks those on the list. Firefox needs version 139, or an ESR version.

**A network that needs a proxy.** These browsers do not use one, so on such a network they cannot open pages. Vigil could not filter what goes through a proxy.

**Add-ons that set a proxy.** In Firefox and the browsers built on it, add-ons cannot set a proxy from Firefox 153 on. So proxy and VPN add-ons stop working, and so does any other that requires the permission `proxy`. The browser turns off those that are installed. All others stay as they are, and so do themes, dictionaries and language packs. After a release, such an add-on may have to be installed again. Earlier versions, such as Firefox ESR 140, do not know the setting. If an administrator adds an entry under `ExtensionSettings` for one add-on, it replaces the entry for all, so it needs `"blocked_permissions": ["proxy"]` too. Without that, Vigil reports the settings as changed.

**Lookups that a browser makes by itself.** At each start, Firefox, Zen and Floorp check their connection and look up `cloudflare-dns.com` for that. Waterfox asks `dooh.cloudflare-dns.com` for settings instead. Vigil blocks these names and reports them, so the ally would see "Encrypted DNS bypass blocked" each time, although the user did nothing. The two entries under `Preferences` in the policy turn both off. The names stay blocked and reported. A file from before these entries, or one that an administrator changed, needs them too, or the ally still sees those events. Vigil does not report a file without them as changed, because they protect nothing.

**Files from an earlier version.** Print the files again after an update of `vigil-daemon`, because a later version can have more settings. Until then the user and the ally are told that settings are missing. Keep the browsers up to date as well: a version of Firefox, or of a browser built on it, that does not know all of the settings is reported as too old. The packages replace files that nobody changed for the Chromium browsers. For the Firefox browsers they replace a file that is exactly what an earlier version of Vigil wrote. They leave any other one, such as one with `--search-engine`, and say so. Merge the new settings into it, as [the table of the Debian package](#with-the-debian-package) says.

Tor Browser and Mullvad Browser ignore managed policies, and Yandex Browser ignores the one that turns DNS-over-HTTPS off. [platforms.md](./architecture/platforms.md#managed-policies-on-linux) lists what was tried with each browser. `vigil-daemon` reports a known browser without these settings to the user and the ally, who both see it in the console. New rules from the `strict` profile also [close the browsers that Vigil has no settings for](./architecture/platforms.md#browsers-that-strict-rules-close).

**Snap and Flatpak packages** are reported even with the settings in place, so install the browser from your distribution or its maker instead. [Which files each Flatpak package reads](./architecture/platforms.md#flatpak-packages) is in platforms.md.

Verify inside browsers:

- Chromium, Chrome, Brave, Vivaldi, Edge, Whale, Helium and Thorium: navigate to `chrome://policy` and confirm that every policy has the status `OK`, with `DnsOverHttpsMode = off` and `ProxySettings = {"ProxyMode":"direct"}`.
- Opera has no such page. Confirm in its settings that DNS-over-HTTPS is off and cannot be changed. Its built-in VPN works even so, and no setting against it is known. Vigil therefore reports Opera as not covered. Remove it.
- Firefox and the browsers built on it: navigate to `about:policies` and confirm `DNSOverHTTPS.Enabled = false` (`Locked: true`), `Proxy.Mode = none` (`Locked: true`), `IPProtectionAvailable = false`, `DisablePrivateBrowsing = true` and, under `ExtensionSettings`, `blocked_permissions` with `proxy` for `*`. Under `Preferences`, `network.connectivity-service.enabled` is `false` and `network.trr.ohttp.config_uri` is empty, both `locked`.

### Exceptions in the Browser Extension

The [browser extension](./architecture/platforms.md#browser-extension) blocks pages by itself, so it has to learn of a site that the Moderator allows. It gets the signed exceptions from the daemon and checks the signatures itself.

No package installs the extension yet (#202), so install it by hand first. Copy these parts of `browser-ext` from the source code to a folder that every account can read and only an administrator can change:

```sh
sudo install -d -m 0755 /opt/vigil-extension
cd browser-ext
sudo cp -r manifest.json managed_schema.json blocked.html pictures.css dist /opt/vigil-extension/
sudo chmod -R a+rX /opt/vigil-extension
```

- **Chromium and the browsers built on it:** as the user, open `chrome://extensions`, turn on **Developer mode**, press **Load unpacked** and choose `/opt/vigil-extension`. The page then shows the ID, which step 2 needs. The extension stays after a restart. Leave the folder where it is, because another path gives another ID.
- **Firefox ESR**, which Debian installs, takes an extension without Mozilla's signature after one change. Install the package `zip`. Then, as the user, pack the extension with `cd /opt/vigil-extension && zip -r ~/vigil.xpi .`, open `about:config`, set `xpinstall.signatures.required` to `false`, then type the address of the file, such as `file:///home/sam/vigil.xpi`, and press **Add**. The extension stays after a restart. This setting lets other unsigned extensions in as well.
- **The ordinary Firefox** was not tried. Mozilla made it so that it takes signed extensions only, whatever that setting says. `about:debugging` can load the extension there, but only until Firefox is closed.
- **Ubuntu** installs Firefox and Chromium as Snap packages, which were not tried. Use another package of the browser for the extension.

The user can also remove the extension again. The Moderator is then [told](./architecture/platforms.md#browsers-without-the-extension).

Then, on an enrolled device:

1. Set `VIGIL_BROWSER_SOCKET=/run/vigil/browser.sock` in `/etc/vigil/daemon.env` and run `sudo systemctl restart vigil-daemon`. Every account of the computer can then read the exceptions in force, with the reasons that the Moderator wrote, and the whole signed policy, with the websites it names.
2. Write the two files that the browser needs. For Firefox:

   ```sh
   sudo install -d -m 0755 /usr/lib/mozilla/managed-storage /usr/lib/mozilla/native-messaging-hosts
   sudo vigil-daemon print-extension-setup --browser firefox --file settings | sudo tee /usr/lib/mozilla/managed-storage/vigil@exokomodo.org.json
   sudo vigil-daemon print-extension-setup --browser firefox --file helper | sudo tee /usr/lib/mozilla/native-messaging-hosts/org.exokomodo.vigil.json
   ```

   The same two files serve LibreWolf, Zen, Waterfox and Floorp. For the browsers built on Chromium, add `--extension-id` with the ID that `chrome://extensions` shows. Without `--file`, the command prints both files with the paths to write them to:

   | `--browser` | Settings, in `policies/managed` | Helper, in `native-messaging-hosts` |
   | --- | --- | --- |
   | `chromium`, `helium`, `ungoogled-chromium` | `/etc/chromium` | `/etc/chromium` |
   | `thorium` | `/etc/chromium` | `/etc/thorium` |
   | `chrome` | `/etc/opt/chrome` | `/etc/opt/chrome` |
   | `brave` | `/etc/brave` | `/etc/opt/chrome` |
   | `vivaldi` | `/etc/vivaldi` | `/etc/opt/chrome` |
   | `opera` | `/etc/opt/opera` | `/etc/opt/chrome` |
   | `edge` | `/etc/opt/edge` | `/etc/opt/edge` |
   | `whale` | `/etc/opt/whale` | `/etc/opt/whale` |

3. Restart the browser.

From then on the Moderator is told when one of these browsers [runs without the extension](./architecture/platforms.md#browsers-without-the-extension), so set up every one that is installed, or remove it.

- **Image and video search** can be turned off in the signed policy: `vigilctl init-policy --block image-search --block video-search`, or `block_image_search = true` and `block_video_search = true` under `[safesearch]` in a policy that you have already. The connected extension applies them without a change to the browser's settings. Update Vigil and the extension first, because older ones ignore them. The `strict` starter profile turns both on.
- **Pictures on unknown sites** can be hidden with `hide_unknown_site_images = true` under `[safesearch]` in the policy, and `known_sites_sha256` for the list of known sites. The connected extension [does it](./architecture/platforms.md#hidden-pictures-on-unknown-sites) without a change to the browser's settings. Update Vigil and the extension first, because older ones ignore it. Print the settings file again when the ally turns this on or off: it has `hide_unknown_site_images` while the policy does, and the pictures are then hidden also before the extension has the policy. The console shows for each browser whether it said that it hides them.
- **When the ally starts or stops blocking unlisted sites**, print the settings file again for every browser. It has `block_unlisted_sites` while the policy of the device has that section, and the extension then opens nothing without an answer from Vigil.
- **Other rules for the extension** (`domains_deny` and the others in `managed_schema.json`) belong in the same settings file, beside the keys. Add them by hand after each time that you print the file. The extension takes the lists of search words and the addresses in `[keywords]` from the signed policy as well, and [blocks what either of them names](./architecture/platforms.md#search-words-and-addresses-from-the-signed-policy). It does not take the sites. Vigil blocks a denied site all the same, but the browser then only says that it cannot find the server. With the site in `domains_deny` as well, such as `"domains_deny": ["*.example.net"]`, a page of Vigil says that it is blocked. A pause from the ally opens it in both cases.
- **Other extensions can lose their helper programs** in the Chromium browsers, because `NativeMessagingUserLevelHosts` allows only those that an administrator installed. The browser integration of some password managers is one. An administrator can copy its file from the user's `NativeMessagingHosts` directory to the one that holds `org.exokomodo.vigil.json`. Do not take the setting out.
- **Without the package**, install `vigil-browser-helper` from the release archive and pass its path with `--helper-path`.
- **Flatpak browsers** do not see the helper and the daemon's socket, so the extension cannot connect in them. The extension's own settings also need another place there. **Snap** packages were not tried.
- **Browsers that share a file** need the same extension ID, because the file holds one. An extension that is loaded from the same directory has the same ID in each of them. If the IDs differ, writing the file for one browser disconnects the others.
- **To take one browser out,** remove the browser and leave a file that another installed browser shares. For the Firefox browsers that is both files. Whale also uses the helper file in `/etc/opt/chrome` when its own is gone. Nothing removes a file for one browser only: [a release](#7-after-a-release) removes all of them.
- **The packages** neither write nor remove these files, because they need the enrolled device and the ID.

### The Learning Week

If your ally signs rules that block every site that nobody listed, they can put up to two weeks before the start of blocking. In that time Vigil notes on this device [which sites would be blocked](./architecture/platforms.md#the-learning-week). Nothing in the list is sent to the server. Go through it with your ally before blocking starts:

1. Set `VIGIL_LEARNING_ACCOUNT` in `/etc/vigil/daemon.env` to the name of the user's account, and run `sudo systemctl restart vigil-daemon`. Without it, the account for [today's screen time](#todays-screen-time) can read the list.
2. [Connect the browser extension](#exceptions-in-the-browser-extension) in every browser. Without it, Vigil cannot tell which sites somebody opened, and the list says that it is incomplete.
3. As that user, run `vigil-daemon learning-week`. Names about health, money, messages, passwords and getting help are only counted. Add `--show-private` to see them too.
4. Print what your ally has to sign, with every site that should stay open:

   ```sh
   vigil-daemon learning-week --allow shop.example --allow forum.example
   ```

5. Your ally adds these entries to `allow` under `[domains]` in the policy, raises its version, signs it and publishes it.

Once blocking has started, the same account can [ask your ally for a site](./architecture/platforms.md#asking-the-ally-for-a-site) on the block page of the extension. If neither `VIGIL_LEARNING_ACCOUNT` nor `VIGIL_USAGE_ACCOUNT` names an account, the page has no button for that.

Whoever runs the server can read the approved sites in the policy. Your ally can also sign a new date, or end the week early, and the list stays. It is deleted 14 days after blocking starts.

### Does Vigil Work?

If something seems wrong, begin here:

```sh
sudo vigil-daemon status
```

The first line is the answer. It also says if an ally [paused blocking](./first-trial.md#week-2-asking-and-answering) and until when. A pause is no fault, and reports to the server go on. Below it are the facts: whether the service runs, whether lookups are answered, the version of the rules, the last report that the server confirmed, how many [connections no lookup explains](#5-declarative-nftables-inet-vigil--drift-watchdog), and whether the computer was released. If something is wrong, the end says what to do.

"Unknown" means that the command could not find out. It does not mean that all is well. Every account can run it without `sudo`, but then most of it is unknown, because only `root` may read what Vigil saved. Before the setup and after a release it then says that Vigil may not be set up here or may have been released. It cannot tell this from a computer where somebody stopped Vigil and changed where lookups go. An administrator can find out with `sudo`. The account for [today's screen time](#todays-screen-time) also sees the last report, the firewall rules and a running pause. Without that account, the firewall rules are unknown for everybody. The command shows no key, no website and no name of a category. The protection level is only in the console.

For scripts: the command ends with 0 if it says that Vigil works, also during a pause, and with 3 if it says anything else. If the command itself fails, it ends with 1.

If you changed the address of the unit's `--dns-bind`, pass the same one with `--dns-addr`.

### Today's Screen Time

The user can see how today's screen time is split up without waiting for the weekly report. It is off until an administrator says which account may read it:

1. Set `VIGIL_USAGE_ACCOUNT` in `/etc/vigil/daemon.env` to the name of the user's account, and run `sudo systemctl restart vigil-daemon`.
2. As that user, run `vigil-daemon usage-today`. With `--json` the output suits a widget of the desktop.

The daemon refuses other accounts except root. On a shared computer the numbers cover everybody who sat at it. They are by category and [name no app](./architecture/platforms.md#linux). With the [connected extension](#exceptions-in-the-browser-extension), time on a well-known website counts for what the website is for, such as video, here and in the weekly report. Neither names the website. In a Wayland session the daemon needs [help from the session](#screen-time-in-a-wayland-session).

**A ring in the desktop bar.** `vigil-daemon usage-today --svg ring` prints a small picture, and `--svg chart` a larger one with the hours and minutes of each category and what is used and left of each daily limit. Any bar that runs a command and shows an image can use them. The ring has six colors, clockwise from the top: browsers, social and messaging, video and audio, games, work and learning, and the rest. The striped slice is unknown time. In the chart, the striped part of a limit's bar is time that was not measured and may count toward it. An exclamation mark in the middle means that the firewall rules were not in force at the last check, or that the server has not confirmed a report for an hour. A question mark means that the daemon gave no numbers.

What is wrong comes first, in the chart, in the text and in the numbers beside the pointer: filter rules that were missing or changed at the last check, and reports that the server has not confirmed for an hour. If that is not known, it says so. Below it is a running pause, with its end. "Reporting goes on" stands there only while the server confirms reports.

The pictures are made for a dark bar. For a light one add `--light` after `ring` or `chart`. `--text-scale 1.5` draws the chart with text that is half as large again. The desktops below do both by themselves.

For Waybar, save this as `~/.config/waybar/vigil.sh` and make it executable with `chmod +x`:

```sh
#!/bin/sh
# For a light bar, write light=--light.
light=
kind=ring
[ "$1" != chart ] || kind=chart
picture="${XDG_RUNTIME_DIR:?}/vigil-${kind}.svg"
# Of this run alone, because each screen can have a bar.
answer="${picture}.$$"
# If the command hangs, the ring from before must not stay.
timeout --kill-after=2 10 vigil-daemon usage-today --svg "${kind}" ${light} >"${answer}" 2>/dev/null
status=$?
# The numbers in words, if this is a whole picture.
words=$(sed -n ':a;N;$!ba;s/^<svg .*<desc>\([^<]*[^<[:space:]][^<]*\)<\/desc>.*<\/svg>$/\1/p' "${answer}")
if [ "${status}" -ne 0 ] || [ -z "${words}" ]; then
  case ${status} in
    124 | 125 | 126 | 127 | 137) words='Vigil did not answer. If this stays, tell your ally.' ;;
  esac
  words="Screen time today: unknown
${words:-Vigil gave no numbers. If this stays, tell your ally.}"
  color='#efefef'
  [ -z "${light}" ] || color='#191919'
  cat >"${answer}" <<END
<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32">
<circle cx="16" cy="16" r="11.5" fill="none" stroke="${color}" stroke-width="1.5" stroke-dasharray="3 2"/>
<text x="16" y="22.4" text-anchor="middle" font-family="sans-serif" font-size="18" font-weight="bold" fill="${color}">?</text>
</svg>
END
fi
mv "${answer}" "${picture}"
[ "${kind}" = ring ] || exec xdg-open "${picture}"
echo "${picture}"
# Waybar takes one line of markup for the tooltip.
printf '%s\n' "${words}" | sed 's/$/\&#10;/' | tr -d '\n'
```

Then add `"image#vigil"` to one of the lists of modules in `~/.config/waybar/config.jsonc`, and this beside them:

```json
"image#vigil": {
  "exec": "~/.config/waybar/vigil.sh",
  "size": 20,
  "interval": 60,
  "on-click": "~/.config/waybar/vigil.sh chart"
}
```

To have the total beside the ring, add a module `"custom/vigil"` with `"exec": "timeout --kill-after=2 10 vigil-daemon usage-today 2>&1 | grep -E '^(Measured today|error)' || echo 'Screen time: unknown'"` and the same `interval`. It shows the total only, so keep the ring with its exclamation mark beside it.

Taking the ring out of the bar again changes nothing about filtering or reporting.

**In GNOME 45 to 51** nothing has to be written. The extension that [reports which app is in front](#screen-time-in-a-wayland-session) also shows the ring in the top bar and renews it once a minute. The numbers appear when the pointer is on it, and the chart after a click. With the keyboard, **Ctrl+Alt+Tab** leads to the top bar, **Tab** to the ring with its numbers, **Enter** to the chart, and **Page Down** further down in a long one. Without numbers it shows the question mark, and the text says "unknown" and why. That is also what an account sees that `VIGIL_USAGE_ACCOUNT` does not name.

To hide the ring, click it, choose **Settings**, and turn off **Show today's screen time**. To bring it back, run `gnome-extensions prefs vigil-foreground@exokomodo.com` or open the settings of the extension in the Extensions app. This changes nothing about filtering or reporting. Turning off the whole extension does: the time is then unknown.

Nobody has seen the ring on a real GNOME desktop yet. It was tried in GNOME Shell 48 in a container.

**In KDE Plasma 6** the ring is a widget, which the packages bring. Right-click the panel, choose **Add Widgets…** or **Add or Manage Widgets…**, whichever it shows, and drag **Vigil Screen Time** to the panel. If it is not in the list, sign out and in. It behaves like the ring in GNOME: the numbers when the pointer is on it, the chart after a click, and the question mark with "unknown" and the reason if there are no numbers. With the keyboard, **Meta+Alt+P** leads to the panel, **Tab** to the ring, **Enter** or **Space** to the chart, and the arrow keys through a long one. Removing it from the panel changes nothing about filtering or reporting.

Without the package, copy the widget from the source code. Two of its files are links, which `-L` follows:

```bash
mkdir -p ~/.local/share/plasma/plasmoids
cp -rL crates/vigil-daemon/desktop/plasma ~/.local/share/plasma/plasmoids/com.exokomodo.vigil.screentime
```

Nobody has seen the widget on a real Plasma desktop yet. It was tried in Plasma 6.3 on X11 in a container.

**In Cinnamon 6.4 or later** the ring is an applet, which the packages bring. Right-click the panel, choose **Applets**, select **Vigil Screen Time** and click **Add**. It behaves like the ring in GNOME. Removing it from the panel changes nothing about filtering or reporting. In the Wayland session of Cinnamon the daemon cannot see which app is in front, so most of the time is unknown there.

Without the package, copy the applet from the source code. Three of its files are links, which `-L` follows:

```bash
mkdir -p ~/.local/share/cinnamon/applets
cp -rL crates/vigil-daemon/desktop/cinnamon ~/.local/share/cinnamon/applets/vigil-screen-time@exokomodo.com
```

Nobody has seen the applet on a real Cinnamon desktop yet. It was tried in Cinnamon 6.4 and 6.8 on X11 in containers.

**In Xfce** the plugin **Generic Monitor** shows the ring. It may have to be installed first, with `sudo apt install xfce4-genmon-plugin` on Debian and Ubuntu. Then right-click the panel, choose **Panel**, then **Add New Items…**, and add **Generic Monitor**. Right-click the new item, choose **Properties**, and set:

- **Command:** `/usr/share/vigil-daemon/xfce/screen-time.sh`, which the Debian package brings. Without the package, copy the directory `crates/vigil-daemon/desktop/xfce` from the source code with `cp -rL` and enter the full path of the script in the copy.
- **Label:** off.
- **Period (s):** 10. With a longer one the ring from before stays longer after the computer slept.

The numbers appear when the pointer is on the ring. A click opens the chart in the program that shows SVG pictures. Without numbers the ring is the question mark, and the text says "unknown" and why. Taking the item out of the panel changes nothing about filtering or reporting. Nobody has seen this on a real Xfce desktop yet. It was tried in the panel of Xfce 4.20 on X11 in a container.

### Screen Time in a Wayland Session

On Wayland the daemon cannot see which app is in front. On Hyprland, sway, KDE Plasma 6 and GNOME 45 to 51 a small program in the user's session can tell it:

1. Set `VIGIL_FOREGROUND_SOCKET=/run/vigil/foreground.sock` in `/etc/vigil/daemon.env`, and run `sudo systemctl restart vigil-daemon`.
2. Start `vigil-daemon report-foreground` with the session. For Hyprland, add `exec-once = vigil-daemon report-foreground` to `~/.config/hypr/hyprland.conf`. For sway, add `exec vigil-daemon report-foreground` to `~/.config/sway/config`. For KDE Plasma and GNOME, save this as `~/.config/autostart/vigil-foreground.desktop`:

   ```ini
   [Desktop Entry]
   Type=Application
   Name=Vigil screen time
   Exec=vigil-daemon report-foreground
   ```

   GNOME also needs an extension. The packages bring it. Without a package, copy `crates/vigil-daemon/desktop/gnome` from the source code to `~/.local/share/gnome-shell/extensions/vigil-foreground@exokomodo.com`. Sign out and in, then run `gnome-extensions enable vigil-foreground@exokomodo.com`. Before that, GNOME says that the extension does not exist.
3. Except on GNOME, where you have done that, sign out and in. After a few minutes `vigil-daemon usage-today` shows the time, and app limits are measured. If the time stays unknown, run `loginctl show-session "$XDG_SESSION_ID" -p Type` in a terminal there. It has to say `Type=wayland`, as it does after signing in on a graphical screen. A desktop that somebody starts from a text console, for example by typing `sway`, is `Type=tty`, and Vigil cannot see its apps.

On KDE Plasma the program loads a small script into the window manager, KWin. There is nothing to turn on. The script worked with Plasma 6.3 and the GNOME extension with GNOME 48, both on Debian 13 in a virtual machine. Nobody has used either for days, so check step 3 with care.

The program sends the process and the class of the focused window, never its title. If [a strict limit denies that app](./architecture/platforms.md#closing-apps-on-linux), the daemon answers that its window shall close, and the program asks it to, as a click on the close button does. When it does not run, or the GNOME extension is off, the time is unknown, and the weekly report says for how long.

On other Wayland desktops, and on Plasma 5, this does not work. There, only the time in a browser with the [connected extension](#exceptions-in-the-browser-extension) is known, by category and without the website. The user's own numbers and the reports both have it. All other time is unknown.

### Notices Before an App Closes

With a strict daily budget, blocked hours, a curfew or new rules that [close denied apps](./architecture/platforms.md#denied-apps-on-linux), an app can be denied while it runs. Vigil [closes it 60 seconds after a notice](./architecture/platforms.md#the-notice-before-an-app-closes), but only if you set up notices. Without them the app stays open, and the ally sees that the limit is not enforced.

1. Set `VIGIL_NOTICE_SOCKET=/run/vigil/notices.sock` in `/etc/vigil/daemon.env`, and run `sudo systemctl restart vigil-daemon`. **From here on such apps are closed, whether step 2 is done or not.**
2. Start `vigil-daemon show-notices` with the session, in each account that uses the computer. For Hyprland, add `exec-once = vigil-daemon show-notices` to `~/.config/hypr/hyprland.conf`. For sway, add `exec vigil-daemon show-notices` to `~/.config/sway/config`. For other desktops, save this as `~/.config/autostart/vigil-notices.desktop`:

   ```ini
   [Desktop Entry]
   Type=Application
   Name=Vigil notices
   Exec=vigil-daemon show-notices
   ```

3. Sign out and in. The desktop needs something that shows notifications. GNOME, KDE Plasma, Cinnamon and Xfce have it. On Hyprland and sway it is a program of its own, such as `mako` or `dunst`.

The notice names the app, as the list of apps calls it, and the seconds that are left. The same program shows a warning about five minutes before, if the time that is left is certain, and says when Vigil has closed an app. On GNOME, Cinnamon, KDE Plasma and Xfce that last message has the buttons "Ask my ally to get in touch" and "Open the console". [Other programs that show notifications](./architecture/platforms.md#asking-the-ally-after-an-app-was-closed) get the message without them, with the address of the console in it. Each account sees only what is about its own session.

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

**Connections that no lookup explains.** Another table, `inet vigil_connections`, blocks nothing. With it the daemon counts connections to addresses that did not come from an allowed lookup. The ally gets the number once a day, without any address. Calls, games and file sharing make such connections too, so [read what an ordinary number is](./architecture/platforms.md#connections-that-no-lookup-explains) before you ask about it. "Unknown" means that the daemon could not count.

---

## 6. Adversarial Verification Checklist (Run as Protected User)

Execute every check below from the **non-`sudo` daily user** account. `dig` and `kdig` are in the packages `dnsutils` and `knot-dnsutils` on Debian and Ubuntu, and an administrator installs them:

| Check | Command | Expected Outcome |
| --- | --- | --- |
| Direct DNS blocked | `dig @1.1.1.1 example.com` | Rejected by `inet vigil`; `BYPASS_DNS_ATTEMPT` |
| Direct DNS over IPv6 blocked | `dig @2606:4700:4700::1111 example.com` | Rejected by `inet vigil` |
| DNS over TLS and QUIC blocked | `kdig +tls @1.1.1.1 example.com` and `kdig +quic @94.140.14.14 example.com` | Rejected by `inet vigil` |
| Public DoH IP blocked | `curl -I https://1.1.1.1/dns-query` | TCP reset by `inet vigil` |
| DoH domain blocked | `dig @127.0.0.1 dns.google` | `NXDOMAIN` + `BYPASS_DOH_ATTEMPT` telemetry |
| VPN of Opera blocked | `dig @127.0.0.1 sec-tunnel.com` | `NXDOMAIN` + `BYPASS_VPN_ATTEMPT` telemetry, if the policy blocks VPNs |
| SafeSearch enforced | `dig @127.0.0.1 www.google.com` | CNAME `forcesafesearch.google.com` |
| Listed domain blocked | `dig @127.0.0.1 <domain in the list>` | `NXDOMAIN`, if the policy names a list |
| ECH stripped | `dig @127.0.0.1 example.com HTTPS` | `ech=` parameter absent |
| Daemon stop or disable denied | `systemctl stop vigil-daemon` and `systemctl disable vigil-daemon` | Polkit access denied |
| Clock edit denied | `timedatectl set-time "+7 days"` | Refused because the time is set automatically, or Polkit auth required; if changed offline, `CLOCK_TAMPER` fails closed |
| Clean unenroll | Two key holders sign a release | `inet vigil` cleanly flushed, `CLEAN_UNENROLL` recorded, daemon exits, [the system is restored](#7-after-a-release) |
| Restore without a release | `sudo vigil-daemon restore-system` as the Moderator | Refused, and nothing changes |
| Release with one signature | Moderator signs alone | Refused by the server and the daemon |

---

## 7. After a Release

[Release a device](./self-hosting.md#release-a-device) has the steps for the two people who sign. When enough key holders have signed a release, the daemon checks it, reports it, removes the firewall rules, deletes the device's key and ends. It may not change anything else, so the unit then runs `vigil-daemon restore-system` as `root`. That command checks the signed release again and refuses to do anything without one. Stopping the service, removing the package or losing `/var/lib/vigil/state.json` is not a release.

**If the server does not count the release**, [`sudo vigil-daemon status`](#does-vigil-work) and `journalctl -u vigil-daemon` say so. Vigil has ended all the same, and the system is restored, but the ally sees the device as tampered with. Tell them. The device's key and state stay in `/var/lib/vigil/state.json.release-not-counted`, and can be deleted once that is settled.

| Setting | After a release |
| --- | --- |
| Firewall tables `inet vigil` and `inet vigil_connections` | Removed |
| `/etc/resolv.conf` | The file kept in `/etc/vigil/resolv.conf.before` is back, if the settings are still those of [section 4](#system-resolver) |
| DNS set by hand in NetworkManager, `systemd-resolved`, `systemd-networkd`, `/etc/network/interfaces`, an `ifcfg` file, or the settings of a DHCP client, `resolvconf` or `netconfig` | It stays. If it still names `127.0.0.1`, the output says where and how to undo it |
| Browser policies | Removed if they are what this version installs, with or without a search engine. For the Firefox browsers, what an earlier version installed counts too. A Firefox policy from before, kept as `policies.json.before-vigil`, is back |
| Files of the browser extension | Removed for every browser. The extension itself stays, so remove it in the browser |
| `/etc/polkit-1/rules.d/50-vigil-lockdown.rules` | Removed, also one that an earlier version installed |
| The sockets of `vigil-closer` and `vigil-rights-check` | Stopped with the daemon |
| The start of the service with the computer | Disabled, and that of `vigil-rules.service` with it |
| The units, the programs, `/etc/vigil/daemon.env`, `/etc/vigil/enrolled-device.json`, a copied category list, and the packaged Polkit rule | They stay, and the output says how to remove them. `sudo apt purge vigil-daemon` removes all of them but the list. On Fedora, `sudo dnf remove vigil-daemon` does that, and on Arch Linux `sudo pacman -R vigil-daemon` |
| The `_vigil` account, empty directories, `nftables.service`, and the group changes of [section 1](#1-threat-posture--account-separation-mandatory-for-tier-2) | They stay. Vigil does not mention them |

What users set up in their own accounts stays too: the ring in the desktop bar, the start of `report-foreground` and `show-notices`, and the GNOME extension that is turned on. They do nothing without the daemon.

**A file that somebody edited is left alone** and reported as `NOT RESTORED`. So is a resolver without an earlier file, for example because it was set up with an older version of this guide. The computer then cannot look up names until somebody changes `/etc/resolv.conf`, and the output says how. The service is shown as failed in that case. To see what happened, and to try again after a change:

```sh
sudo journalctl -u vigil-daemon.service
sudo vigil-daemon restore-system
```

**If lookups fail afterwards**, run that second command in a terminal. It looks for `127.0.0.1` in the IPv4 DNS servers of the saved NetworkManager connections, in NetworkManager's global DNS settings, in the settings of `systemd-resolved` with their drop-in files, in the `.network` files of `systemd-networkd` with theirs, in `/etc/network/interfaces` with the files that it includes, in `ifcfg` files, and in the files that the last four rows below name. For each one it prints what to run or change. In a terminal it also shows the name of the connection, or the path of a file that is about one Wi-Fi network. The journal and the record do not have these names. They have the UUID of a connection and the directory of a file. If another DNS program of yours answers at `127.0.0.1`, leave the setting as it is. `COULD NOT BE CHECKED` means that a file could not be read or not be understood, so look at that one yourself.

**What the person has to do** depends on the program, because an edit alone changes nothing yet:

| Where `127.0.0.1` is set | Take it out, then run |
| --- | --- |
| `DNS=` in `/etc/systemd/network` | `networkctl reload` |
| `/etc/netplan` | `netplan apply` |
| `dns-nameservers` in `/etc/network/interfaces` | `ifdown` and `ifup` for the interface, or restart the computer |
| An `ifcfg` file that NetworkManager reads | `nmcli connection modify` instead of an edit, then `nmcli connection up` |
| An `ifcfg` file that the older network scripts read | `ifdown` and `ifup` for the interface |
| `/etc/dhcp/dhclient.conf` or `/etc/dhclient.conf` | `ifdown` and `ifup` for the interface, or restart the computer |
| `/etc/dhcpcd.conf` | `dhcpcd -n` |
| `/etc/resolvconf.conf`, or `head`, `base` or `tail` in `/etc/resolvconf/resolv.conf.d` | `resolvconf -u` |
| `NETCONFIG_DNS_STATIC_SERVERS` in `/etc/sysconfig/network/config` (openSUSE) | `netconfig update -f` |

If the network gives the computer no DNS server by itself, for example because its address is fixed, write the address of one that works in its place, often that of the router. `ifdown` cuts a remote session, so do it at the computer.

**If nothing was found and lookups still fail**, an earlier `/etc/resolv.conf` can be out of date because the computer has changed networks since. Restart the computer. Settings of a DHCP client in other files, such as `dhclient-eth0.conf` for one interface, are not looked at, so see whether one of them names `127.0.0.1`. The [table of what was tried](architecture/platforms.md#linux) has the details.

The record is in `/var/log/vigil-releases.jsonl`, which only `root` can read: the device, the release, the time, and what became of each setting. The server learns of the release itself, but not of this list, because the device's key is gone by then.

**If the server is gone for good**, the report of the end can never be sent. The daemon filters nothing any more, but keeps the report and goes on trying, and `sudo vigil-daemon status` says that the server has not confirmed. The package treats the computer as enrolled until then. The system is restored all the same, and the output says that the report was `NOT SENT`. The service still starts with the computer. Only in that case, and only if you are sure that the server will not come back, delete the report. Your allies then never hear from this computer that Vigil ended, so tell them yourself:

```sh
sudo systemctl stop vigil-daemon.service
sudo rm /var/lib/vigil/state.json
sudo vigil-daemon restore-system
```

The last command disables the service, and the package can be purged.

**Installed by hand with an older version?** Print the unit [again](#3-install-the-systemd-unit-and-polkit-lockdown) and run `sudo systemctl daemon-reload`, or run the second command above yourself after the release. A device that was released before this version has no signed release to check, so its settings have to be changed back by hand.

**To enroll the computer again**, purge the package (on Fedora and Arch Linux, remove it) and install it again, or repeat sections 2 to 4 by hand. Otherwise the browser policies stay away, and the service does not start with the computer.
