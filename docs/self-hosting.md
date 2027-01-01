# Running a Vigil Server

This page is for whoever keeps a `vigil-server` running for a household, church or small group. It covers
installation, HTTPS, the first moderator, backups, recovery, upgrades and common problems. You need to be able to
open a terminal and paste commands. You do not need to know how Vigil works inside.

It covers the server only. To protect a computer or phone afterwards, use the
[guide for its platform](./README.md#hardening--deployment-guides), and check first
[what works there today](./architecture/platforms.md).

Every step was run on a clean system, with the exceptions listed under [What has been tested](#what-has-been-tested).
**We know of nobody who has set up a server for a real group with it yet.** Please report steps that are unclear.

## Before you start

You need:

- **A computer that stays on**, with Ubuntu 24.04, Debian 13 or another Linux that uses `systemd`. A small rented server
  or a spare PC is enough. The commands were tested on these two, and use their package names.
- **A domain name** that points to that computer, such as `vigil.example.org`. Replace that name everywhere below.
- **Ports 80 and 443 open** from the internet, in your router and firewall. Do not open port 8080.

Decide who runs it:

- **Not the person being protected.** Whoever is an administrator on this computer can stop the server, and with it
  every alert.
- **Someone the group trusts with its records.** Most of what the server stores is
  [not encrypted](./architecture/private-data.md), so the operator can read it. Do not
  open the database out of curiosity, and guard backups like the server itself.
- **Two moderators are safer than one.** Vigil cannot replace a lost signing key ([Accounts and keys](#accounts-and-keys)), and the
  second one is told when somebody gets into the account of the first.

You create an account for yourself with a token from the server, and invite the first moderator with a link. The installation is manual, unless you use the
[Debian package](#with-the-debian-package), the [Arch Linux package](#with-the-arch-linux-package) or the [Fedora package](#with-the-fedora-package).

## 1. Install the server

Install the tools that this page uses:

```sh
sudo apt-get update
sudo apt-get install -y curl jq openssl sqlite3 gpg git nano build-essential
```

Where this page says to change a file, `sudo nano` followed by the file's name opens it. Ctrl-O and Enter save, and
Ctrl-X closes.

### With the Debian package

On Debian and Ubuntu, a [release](https://github.com/exokomodo/vigil/releases) after 0.2.0 comes with
`vigil-server_<version>_amd64.deb`. It is not signed, so compare it with the release's `SHA256SUMS`. To build it from
the source instead, use `make build/deb/server`, which needs Rust, Node.js and `dpkg`.

```sh
sudo apt install ./vigil-server_<version>_amd64.deb
sudo nano /etc/vigil-server/server.env
sudo systemctl enable --now vigil-server vigil-backup.timer
```

In the second line, replace `vigil.example.org` with your own domain name. Now [save the server's
keys](#save-the-servers-keys-now), and go on with [HTTPS](#2-put-https-in-front). You can skip the rest of step 1, except
for `vigilctl`: the package does not have it, and you need it to [practise a restore](#6-practise-a-restore). It is in the
archive of the release, as [below](#get-the-program). If you built the package yourself, it is at `target/release/vigilctl`.

The package uses the same account and the same places as this page. These steps are different:

| Where this page | With the package |
| --- | --- |
| changes options in `/etc/systemd/system/vigil-server.service` | Change `VIGIL_SERVER_OPTIONS` in `/etc/vigil-server/server.env`, then run `sudo systemctl restart vigil-server`. For [alerts by email](#add-the-protected-person-and-an-alert-channel), add `--mail-account-file /etc/vigil-server/mail-account` there |
| removes the bootstrap token | Run only `sudo rm /etc/vigil-server/bootstrap-token` |
| [creates a daily backup](#5-back-up) | It is there. The command above turned it on |
| [upgrades](#upgrade) | Install the new package. It first saves a copy of the database in `/var/backups/vigil-server`, and then starts the new version. If the copy fails, the old version runs on, and the package says what to do. To go back, install the old package and [restore](#restore-for-real) that copy |

**Removing the package deletes no records.** `apt remove` stops the server and keeps everything, so installing the
package again goes on where it stopped. `apt purge` deletes the settings and the two tokens. It never deletes the database,
the key file or a backup, and says where they are: `/var/lib/vigil-server` and `/var/backups/vigil-server`. Delete them
yourself if nobody needs them any more. Files that you put into `/etc/vigil-server` stay too, such as the mail account.

**Moving from an installation by hand.** Install the package. The server keeps running with the old program. Put the options of
`/etc/systemd/system/vigil-server.service` into `/etc/vigil-server/server.env`, except for `--listen 127.0.0.1:8080`,
`--db`, `--backup-dir` and the two tokens, which the package sets. Then delete what the package replaces, and start its server:

```sh
sudo rm /etc/systemd/system/vigil-server.service /usr/local/bin/vigil-server
sudo rm -f /etc/systemd/system/vigil-backup.service /etc/systemd/system/vigil-backup.timer /usr/local/bin/vigil-backup
sudo systemctl daemon-reload
sudo systemctl reenable vigil-server vigil-backup.timer
sudo systemctl restart vigil-server vigil-backup.timer
```

This needs the database at `/var/lib/vigil-server/vigil.db`. The package does not back up one that is elsewhere.

### With the Arch Linux package

There is no download, and the package is not in the AUR. Build it on a computer that runs Arch Linux, with Rust,
Node.js and `base-devel`:

```sh
make build/arch/server
sudo pacman -U target/arch-server/vigil-server-<version>-1-x86_64.pkg.tar.zst
```

It installs the same files as [the Debian package](#with-the-debian-package). Go on there with the second command. What
follows it applies here too, except for this:

- **If the database cannot be copied, nothing is upgraded.** A pacman hook makes the copy before any file changes. If
  that fails, `pacman` stops, and the old version stays installed and runs on. Make room or repair what is named, and
  run the same command again.
- **When the package is installed over a database that is there already**, `pacman` cannot be stopped. If the copy
  fails, the package is installed, says so, and does not start the server. Do not start it or restart the computer
  before you have made room and installed the package again.
- **There is no purge.** `pacman -R` stops the server, keeps the database, the key file, the settings, the tokens and
  the backups, and says where they are.
- **Licences** are in `/usr/share/licenses/vigil-server`.

The other commands on this page install programs with `apt-get`. Use `pacman` in their place.

### With the Fedora package

There is no download. Build it on a computer that runs Fedora, with Rust, Node.js, `gcc`, `make` and `rpm-build`:

```sh
make build/rpm/server
sudo dnf install ./target/rpm-server/vigil-server-<version>-1.x86_64.rpm
```

The package is not signed, so `dnf` says that it skipped a check. It installs the same files as
[the Debian package](#with-the-debian-package). Go on there with the second command. What follows it applies here too,
except for this:

- **If the database cannot be copied, nothing is upgraded.** The old version runs on. Make room or repair what the
  package names, and run the same command again.
- **There is no purge.** `dnf remove` stops the server, keeps the database, the key file, the settings, the tokens and the
  backups, and says where they are.
- **Use [Caddy](#caddy) for HTTPS**, and install it with the commands below. Fedora's package of Caddy tells SELinux what
  Caddy needs, but only if the first of them came before it. Otherwise Caddy does not start. SELinux does not let nginx
  reach the server, so nginx answers with `502 Bad Gateway`.
- **SELinux** can stay on. The package changes nothing about it.
  [What was tried](./architecture/platforms.md#selinux) was a system with Fedora's own policy.

```sh
sudo dnf install policycoreutils-python-utils
sudo dnf install caddy
sudo systemctl enable --now caddy
```

The other commands on this page install programs with `apt-get`. Use `dnf` in their place. The names can differ: `gpg` is in
`gnupg2`, and `sqlite3` in `sqlite`, which comes with the package.

### Get the program

The rest of step 1 is for an installation by hand.

**Build it from source for now.** The latest release, 0.2.0, is too old for this page: it forgets its keys at every
restart and has none of the options below. The build needs about 2 GB of free
memory and 3 GB of disk space.

Install Rust with the command that [rustup.rs](https://rustup.rs/) shows, and press Enter when it asks how to proceed.
The terminal that is open does not know the new programs yet, so the first line below loads them. A new terminal does
that by itself:

```sh
. "$HOME/.cargo/env"
git clone https://github.com/exokomodo/vigil.git
cd vigil
cargo build --release --locked -p vigil-server -p vigil-cli
sudo install -m 0755 target/release/vigil-server target/release/vigilctl /usr/local/bin/
git rev-parse HEAD
```

Write down the last line. It says exactly which version you run, which `vigil-server --version` does not do between
releases. The build takes several minutes, and longer on a small machine. You can also build on another computer with the same Linux version and
processor type, and copy the two files.

**Once a release newer than 0.2.0 is out**, you can download the archive for `x86_64-unknown-linux-gnu` and the file
`SHA256SUMS` from the [releases page](https://github.com/exokomodo/vigil/releases) instead. Check the download, which
has to say `OK`, before you unpack it. Then install the same two programs from the unpacked folder:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf vigil-*-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 vigil-*-x86_64-unknown-linux-gnu/vigil-server \
  vigil-*-x86_64-unknown-linux-gnu/vigilctl /usr/local/bin/
```

### Give it an account and its secrets

The server gets its own account, called `vigil-server`, so that it cannot touch anything else:

```sh
sudo useradd --system --home-dir /var/lib/vigil-server --no-create-home \
  --shell /usr/sbin/nologin vigil-server
sudo install -d -m 0750 -o root -g vigil-server /etc/vigil-server
```

Create two secrets. The first lets you create your own account on the server, the second lets you read the server's metrics:

```sh
for name in bootstrap-token metrics-token; do
  openssl rand -hex 32 |
    sudo install -m 0640 -o root -g vigil-server /dev/stdin "/etc/vigil-server/$name"
done
```

### Start it with the computer

Create the service file:

```sh
sudo tee /etc/systemd/system/vigil-server.service > /dev/null <<'EOF'
[Unit]
Description=Vigil server
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
User=vigil-server
Group=vigil-server
UMask=0077
StateDirectory=vigil-server
StateDirectoryMode=0700
ExecStart=/usr/local/bin/vigil-server \
  --listen 127.0.0.1:8080 \
  --public-address https://vigil.example.org \
  --db /var/lib/vigil-server/vigil.db \
  --bootstrap-token-file /etc/vigil-server/bootstrap-token \
  --metrics-token-file /etc/vigil-server/metrics-token \
  --backup-dir /var/backups/vigil-server
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
# The list of deleted records is saved there as well. The dash lets the server start without the directory
ReadWritePaths=-/var/backups/vigil-server
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now vigil-server
```

Check it:

```sh
systemctl status vigil-server --no-pager
curl -sS --fail-with-body --retry 5 --retry-connrefused http://127.0.0.1:8080/api/v1/health/ready | jq
```

The first should say `active (running)`, the second `"status": "ok"`. A line that says `Failed to connect` before that
is normal while the server starts. If the status is not `ok`, the check that is not `ok` says why. See
[When something goes wrong](#when-something-goes-wrong). [server.md](./architecture/server.md#server) lists every
option.

`127.0.0.1` means that only this computer can reach the server. Keep it that way. The next step lets others in, with
encryption.

### Save the server's keys now

The first start created `/var/lib/vigil-server/vigil.db.keys`. **Without this file a backup of the database is of
little use, and every device has to be set up again.** Print it and save the one line in your password manager:

```sh
sudo cat /var/lib/vigil-server/vigil.db.keys
```

It never changes, unless you [replace lost keys](#the-servers-key-file-is-lost). Do not keep it in the same place
as your database backups: whoever has both can read the encrypted settings too.

## 2. Put HTTPS in front

The server speaks plain HTTP, so a *reverse proxy* has to stand in front of it, answer on the internet and encrypt the
connection. Use **one** of the two below. Caddy is easier, because it gets and renews the certificate by itself.

**A certificate that you made yourself does not work**, even if you install it on every device. The Linux client accepts
only certificates from public authorities, such as Let's Encrypt, which both ways below use.

Both examples also:

- **Close `/dns-query`.** Anyone who can reach it can use your server to look up names. To use the
  [DNS gateway](./dns-gateway.md#21-dns-over-https-rfc-8484), open it for your own network only.
- **Close `/api/v1/metrics`**, which only this computer needs.
- **Add `Strict-Transport-Security`**, so that browsers insist on HTTPS. The server sends the other
  [security headers](./architecture/server.md#security-headers) itself. Do not add them again.
- **Keep secrets and looked-up names out of the logs.** Apple devices managed by Vigil send a
  [secret in the address](./architecture/server.md#apple-mdm).

### Caddy

```sh
sudo apt-get install -y caddy
```

Empty the settings file and open it:

```sh
sudo truncate -s 0 /etc/caddy/Caddyfile
sudo nano /etc/caddy/Caddyfile
```

Paste this, with your own domain:

```caddyfile
{
    log default {
        format filter {
            wrap console
            fields {
                request>headers delete
                request>uri query {
                    delete secret
                    delete dns
                }
            }
        }
    }
}

vigil.example.org {
    header Strict-Transport-Security "max-age=31536000"

    @closed path /dns-query /dns-query/* /api/v1/metrics
    respond @closed 404

    reverse_proxy 127.0.0.1:8080
}
```

To open `/dns-query` to a home network, replace the `@closed` line with these. The addresses are an example:

```caddyfile
    @closed path /api/v1/metrics
    @dns {
        path /dns-query /dns-query/*
        not remote_ip 192.168.1.0/24
    }
    respond @dns 404
```

Check the file and load it. It should say `Valid configuration`. A warning that the input is not formatted is harmless:

```sh
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

### nginx

Get a certificate first. The hook makes nginx use each renewed one:

```sh
sudo apt-get install -y nginx certbot python3-certbot-nginx
sudo certbot certonly --nginx --domain vigil.example.org \
  --deploy-hook 'systemctl reload nginx'
```

Create the settings file with `sudo nano /etc/nginx/sites-available/vigil`, and paste this, with your own domain in all
five places:

```nginx
# $uri leaves out what follows the question mark, which can hold a secret.
log_format vigil '$remote_addr [$time_local] "$request_method $uri" $status';

server {
    listen 80;
    listen [::]:80;
    server_name vigil.example.org;
    access_log /var/log/nginx/vigil.log vigil;
    return 301 https://vigil.example.org$request_uri;
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name vigil.example.org;

    ssl_certificate /etc/letsencrypt/live/vigil.example.org/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vigil.example.org/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    access_log /var/log/nginx/vigil.log vigil;
    error_log /var/log/nginx/vigil-error.log crit;

    # Lists of sites to block are larger than nginx accepts by default.
    client_max_body_size 64m;

    add_header Strict-Transport-Security "max-age=31536000" always;

    location /dns-query {
        return 404;
    }

    location = /api/v1/metrics {
        return 404;
    }

    # Apple devices send a secret in the address, and the error log would repeat it.
    location /api/v1/mdm/ {
        error_log /dev/null crit;
        proxy_pass http://127.0.0.1:8080;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
```

To open `/dns-query` to a home network, replace its block with this. The addresses are an example:

```nginx
    location /dns-query {
        allow 192.168.1.0/24;
        deny all;
        proxy_pass http://127.0.0.1:8080;
    }
```

Switch the site on, check the files and load them. If the check says `Address family not supported`, the computer has
no IPv6. Delete the two lines with `[::]`. A warning that `listen ... http2` is deprecated is harmless:

```sh
sudo ln -s /etc/nginx/sites-available/vigil /etc/nginx/sites-enabled/vigil
sudo nginx -t
sudo systemctl reload nginx
```

### Check it from outside

On another computer or a phone, open `https://vigil.example.org/`. The Vigil console should appear without a
certificate warning. Then run these there. The first should print `ok`, the other two `404`:

```sh
curl -sS --fail-with-body https://vigil.example.org/api/v1/health/ready | jq -r .status
curl -s -o /dev/null -w '%{http_code}\n' https://vigil.example.org/dns-query
curl -s -o /dev/null -w '%{http_code}\n' https://vigil.example.org/api/v1/metrics
```

## 3. Create the accounts

There are two kinds of account, and they never mix:

- **The operator account** is for whoever looks after the server, so for you. It shows how the server is doing and can invite
  moderators. It [shows nobody's records](./architecture/server.md#operator-accounts).
- **A moderator**, also called an ally, sets the rules for a person and gets the alerts. They need a *signing key*,
  which approves rules, and a password, which opens the console. What each one can do is in
  [trust-and-keys.md](./architecture/trust-and-keys.md#who-holds-what).

**If you do both, as in many households, you have two accounts**, each with its own password. So running the server gives nobody a
look at records, and somebody else can take over the server without becoming a moderator. The protected person should have neither.

### Create an operator account

This prints the setup token, which is the bootstrap token from step 1:

```sh
sudo cat /etc/vigil-server/bootstrap-token
```

Open `https://vigil.example.org/operator` and choose **Set up a new server**. Enter the token, a name to sign in with, and a new
password from your password manager. You are signed in at once. Do this soon, and give the token to nobody: until your account
exists, whoever has it can take the server.

The token is worthless from now on. [Remove it](#remove-the-bootstrap-token).

**On a server that has moderators already, the token does nothing.** There, and for every further account, a command on the
server creates one. It writes the password to a new file, which only the server's account and `sudo` can read:

```sh
sudo -u vigil-server vigil-server create-operator --db /var/lib/vigil-server/vigil.db --name robin \
  --password-file /var/lib/vigil-server/operator-password
sudo cat /var/lib/vigil-server/operator-password
```

Save the password in a password manager, sign in at `https://vigil.example.org/operator`, and delete the file:

```sh
sudo rm /var/lib/vigil-server/operator-password
```

If you lose the password, run `remove-operator` with the same `--db` and `--name`, then create the account again with the command
above. That also ends the invitations that nobody has used yet.

The account lists the moderators with their email addresses, and can [turn off the sign-in of one](#turn-off-a-moderators-sign-in).
**Moderators and users should know** that whoever controls the machine can still
[open the database](./architecture/private-data.md).

### Invite the first moderator

1. **You make the invitation.** After you signed in, the page asks for the first moderator. Press **Make the First Invitation**.
   Send the link to the person in a message that nobody else can read, because whoever opens it first can use it. It works once,
   for 7 days. If you are the moderator yourself, press **Open it here**.
2. **The moderator opens the link** on their own device. The page creates their signing key, which they have to save, and asks for
   their name, their email address and a new password. You see neither the key nor the password. If they do not want to
   trust your server with the key, they can use
   [`vigilctl keygen`](./architecture/trust-and-keys.md#moderator-signing-key) instead.
3. **They sign in** to the console at `https://vigil.example.org/`.

If the link is lost or too old, make another one on the same page.

### Create the accounts on the command line

This does the same without a browser. Skip it if both accounts exist. Do the rest of this section, and the next one, in one
`bash` terminal on the server. It asks for the details without showing a password, and keeps secrets out of the command history.

First your own account. The password needs at least 15 characters:

```bash
SERVER=https://vigil.example.org
read -r -p 'Name of the operator account: ' OPERATOR
read -r -s -p 'New password for it: ' OPERATOR_PASSWORD; echo
export OPERATOR OPERATOR_PASSWORD
```

Some home routers do not let a computer reach its own public name. If the next command cannot connect although the
[check from outside](#check-it-from-outside) worked, type `SERVER=http://127.0.0.1:8080` and run it again.

```bash
jq -n '{name: env.OPERATOR, password: env.OPERATOR_PASSWORD}' |
  curl -sS --fail-with-body "$SERVER/api/v1/operator/register" \
    -H 'Content-Type: application/json' \
    -H @<(printf 'X-Bootstrap-Token: %s\n' "$(sudo cat /etc/vigil-server/bootstrap-token)") \
    -d @- | jq
```

It prints the ID of the account, which starts with `opr_`.

#### Make an invitation

Sign in and make one for the moderator:

```bash
OPERATOR_TOKEN=$(jq -n '{name: env.OPERATOR, password: env.OPERATOR_PASSWORD}' |
  curl -sS --fail-with-body "$SERVER/api/v1/operator/login" \
    -H 'Content-Type: application/json' -d @- | jq -r .token)
curl -sS --fail-with-body "$SERVER/api/v1/operator/invitations" -d '{}' \
  -H 'Content-Type: application/json' \
  -H @<(printf 'Authorization: Bearer %s\n' "$OPERATOR_TOKEN") | jq -r --arg server "$SERVER" '$server + "/invitation#invitation=" + .secret'
unset OPERATOR_PASSWORD OPERATOR_TOKEN
```

It prints the link. If it starts with `http://127.0.0.1:8080`, put the public address of the server there before you send it.

#### Accept an invitation

The moderator can open the link in a browser. Without one, they create a key with
[`vigilctl keygen`](./architecture/trust-and-keys.md#moderator-signing-key). Then they answer these questions. **They type the
password themselves**, and you should not see it. It needs at least 15 characters. The invitation is the part of the link after
`invitation=`:

```bash
read -r -s -p 'Invitation: ' INVITATION; echo
read -r -p 'Email: ' EMAIL
read -r -p 'Name: ' NAME
read -r -p 'Public key: ' PUBLIC_KEY
read -r -s -p 'New password: ' PASSWORD; echo
export INVITATION EMAIL NAME PUBLIC_KEY PASSWORD
```

```bash
jq -n '{secret: env.INVITATION, email: env.EMAIL, display_name: env.NAME, password: env.PASSWORD,
        signing_pk_b64: env.PUBLIC_KEY}' |
  curl -sS --fail-with-body "$SERVER/api/v1/invitations/accept" \
    -H 'Content-Type: application/json' -d @- | jq
```

It prints the new account, with an ID that starts with `mod_`. If it prints an `error` about the email address, the key or the
password, correct it and start again. The invitation still works. The moderator can now sign in to the console.

### Remove the bootstrap token

It works only once, on a server where nobody has an account. Remove it, and the option that names it:

```sh
sudo rm /etc/vigil-server/bootstrap-token
sudo sed -i '/--bootstrap-token-file/d' /etc/systemd/system/vigil-server.service
sudo systemctl daemon-reload
sudo systemctl restart vigil-server
```

### Sign in on the command line

The moderator can do the next steps in the console. On the command line they need a session. Say first who signs in. If
the moderator just created their account in this terminal, skip this:

```bash
SERVER=https://vigil.example.org
read -r -p 'Email: ' EMAIL
read -r -s -p 'Password: ' PASSWORD; echo
export EMAIL PASSWORD
```

This stores a session in `TOKEN` for 24 hours and defines a short command, `api`, that uses it:

```bash
TOKEN=$(jq -n '{email: env.EMAIL, password: env.PASSWORD}' |
  curl -sS --fail-with-body "$SERVER/api/v1/mod/login" \
    -H 'Content-Type: application/json' -d @- | jq -r .token)
unset PASSWORD
api() {
  curl -sS --fail-with-body "$SERVER$1" -H 'Content-Type: application/json' \
    -H @<(printf 'Authorization: Bearer %s\n' "$TOKEN") "${@:2}"
}
```

### Add the protected person and an alert channel

Create the person being protected, called a *user*. The moderator who does this becomes responsible for them. In the
console this is **Add a Person or a Device**, which also writes the settings for a Linux computer. On the command line:

```bash
read -r -p 'Name of the protected person: ' NAME
export NAME
USER_ID=$(jq -n '{display_name: env.NAME}' | api /api/v1/mod/users -d @- | jq -r .id)
echo "$USER_ID"
```

Keep the ID. The rules need it, and so do some of the commands below. In a new terminal, list the people with their IDs
and set it again:

```bash
api /api/v1/mod/users | jq -r '.[] | "\(.id)  \(.display_name)"'
read -r -p 'ID of the protected person: ' USER_ID
```

**Without an alert channel, nobody is told when protection stops.** Alerts only appear in the console, for whoever
happens to look. The simplest channel is [ntfy](https://ntfy.sh/), an app that shows notifications on a phone.

The console can set it up, test it, replace it and turn it off: open **How Alerts Reach You** and follow the steps. Every moderator can
do that for themselves. The rest of this section does the same on the command line, which the other kinds of channel
need.

Anyone who knows an ntfy topic can read it, so this makes up one that nobody can guess:

```bash
TOPIC="vigil-$(openssl rand -hex 16)"
jq -n --arg topic "$TOPIC" \
  '{kind: "ntfy", min_severity: "INFO", config: {base_url: "https://ntfy.sh", topic: $topic}}' |
  api /api/v1/mod/alerts/channels -X PUT -d @- | jq
echo "$TOPIC"
```

Subscribe to that topic in the app. An alert
[says that something happened, not what](./architecture/server.md#what-an-alert-says). `INFO` also sends access
requests and difficult check-ins. With `--public-address`, a tap on the alert for a request opens [its
page](./architecture/server.md#the-page-for-one-request). If your service file has no `--public-address` yet, add it as
[above](#start-it-with-the-computer), then restart the server. Use `WARN` for problems only.
[Alerts](./architecture/server.md#alerts) lists the other kinds of channel with their settings, and which addresses are
refused.

**Test the channel** with the `id` in the answer above:

```bash
read -r -p 'ID of the channel: ' CHANNEL_ID
api "/api/v1/mod/alerts/channels/$CHANNEL_ID/test" -X POST | jq
```

The phone should show a test alert within seconds. `delivered` says that the ntfy server took it, not that your phone
got it, so look. If nothing comes, see [Alerts do not arrive](#alerts-do-not-arrive).

**Alerts by email** need a mail account that the server can send from, for example one that you create at your mail
provider for this. Many providers want an *app password* here instead of the usual one. With it, moderators only type
their address under **How Alerts Reach You**, and enter a code that the server sends there. This asks for the account,
and keeps the password out of the history of your terminal:

```bash
read -r -p 'Mail server, such as smtp.example.org: ' MAIL_HOST
read -r -p 'Address to send from: ' MAIL_FROM
read -r -p 'User name, often the same address: ' MAIL_USER
read -r -s -p 'Password: ' MAIL_PASSWORD && echo
export MAIL_HOST MAIL_FROM MAIL_USER MAIL_PASSWORD
jq -n '{host: env.MAIL_HOST, port: 587, from: env.MAIL_FROM, username: env.MAIL_USER, password: env.MAIL_PASSWORD}' |
  sudo install -m 0640 -o root -g vigil-server /dev/stdin /etc/vigil-server/mail-account
unset MAIL_PASSWORD
grep -q -- --mail-account-file /etc/systemd/system/vigil-server.service ||
  sudo sed -i 's|^  --listen .*|&\n  --mail-account-file /etc/vigil-server/mail-account \\|' /etc/systemd/system/vigil-server.service
sudo systemctl daemon-reload
sudo systemctl restart vigil-server
```

Then let a moderator turn on alerts by email in the console, because nothing else tests the account. If no code arrives,
or the server does not start, `sudo journalctl -u vigil-server -n 5` says why. To change the account later, do the same
again. Use port 465 if your provider says so. The
companies that carry an email can read it, and an alert
[says only that something happened](./architecture/server.md#what-an-alert-says).

The user view needs a sign-in code. This prints one, which works once and for 15 minutes:

```bash
api "/api/v1/mod/users/$USER_ID/login-code" -X POST | jq -r .login_code
```

### Add a second moderator

Do this soon. A moderator cannot create an account for somebody else. They invite the person, who chooses their own
password and signing key.

**The first moderator can do it alone**, in the console under **Other Moderators**. They choose the protected person and a role, and send the link.
Whoever opens it creates a signing key and a password, and has the role at once.

The steps below are for a moderator who is not to help one certain person yet, and for a new [organization](#add-another-organization).

1. **You need [an operator account](#create-an-operator-account).** A server that was set up with an older version may have none yet.
2. **You make the invitation.** Sign in at `https://vigil.example.org/operator` and press **Make an Invitation**. Send the link to the
   person in a message that nobody else can read, because whoever opens it first can use it. It works once, for 7 days. If you sent
   it to the wrong person, take it back on the same page.
3. **They open the link** on their own device, create their signing key and choose a password. At the end the page shows their ID,
   which starts with `mod_`. They send it to the first moderator.
4. **The first moderator gives them a role** for the protected person, in the console under **Other Moderators**.

Until step 4, the new moderator sees nobody's record.

Steps 2 to 4 work on the command line too. In the same `bash` terminal as above, give the name and the password of your operator account:

```bash
read -r -p 'Name of the operator account: ' OPERATOR
read -r -s -p 'Its password: ' OPERATOR_PASSWORD; echo
export OPERATOR OPERATOR_PASSWORD
```

Then [make an invitation](#make-an-invitation), and let them [accept it](#accept-an-invitation), as for the first moderator.
The first moderator then signs in, and connects the account to the protected person:

```bash
read -r -p 'ID of the new moderator: ' BACKUP_ID
jq -n --arg moderator "$BACKUP_ID" --arg user "$USER_ID" \
  '{moderator_id: $moderator, user_id: $user, role: "backup"}' |
  api /api/v1/mod/assignments -d @- | jq
```

They need an alert channel of their own. What each role may do is in
[Assignment rules](./architecture/trust-and-keys.md#assignment-rules).

**Before you set up the first device, add a third person** in the same way. Releasing a device takes the signing keys
of two people, and each device learns whose keys count when it is set up. With three, one lost key does not leave a
device that nobody can release. Keep the public keys of the second and third person at hand, because the device setup
asks for them. [Who can release a device](./architecture/trust-and-keys.md#who-can-release-a-device) has the details.

When you are done, end the session:

```bash
api /api/v1/mod/logout -X POST
unset TOKEN
```

### Add another organization

Skip this unless groups who must not see each other share the server, such as two churches. Each organization has its own
moderators, people and devices, and none can tell that there are others.

You need an [operator account](./architecture/server.md#operator-accounts). Add the organization at
`https://vigil.example.org/operator`, or from a computer that has `vigilctl`:

```sh
vigilctl organization create --server https://vigil.example.org --operator robin \
  --password-file operator-password --name 'Riverside Church' --invitation-file invitation
```

`--password-file -` reads the password from standard input, for example from a password manager. The file `invitation` then holds a
link that works once, within 7 days. **Save the ID of the organization**, which starts with `org_`. You need it to invite more
moderators, and also the first one if the link is lost.

Send the link to the first moderator of the organization. They create their account with it, as
[above](#invite-the-first-moderator).

They then sign in to the console and add people of their own. **You [invite](#add-a-second-moderator) the other moderators of the
organization**, with its ID in the field under **For an organization that you added**. Without the ID, the person joins the organization
of the server itself, and the others cannot see them. The console shows its
moderators the ID and the name, and any of them can change the name there or with `vigilctl organization rename`.

## 4. Publish the first rules

A device blocks nothing until a moderator has published rules, and shows as `degraded`. **The moderator does this on
their own computer**, not on the server, because it needs their signing key. What to block is a decision for the
moderator and the protected person together. `vigilctl block-choices` says in plain words what there is.

**Without a terminal**, open **Publish Signed Rules** in the console and follow the link to sign the first rules. That
[page](./architecture/server.md#page-for-the-first-rules) takes the signing key and cannot send it, but whoever runs the
server controls the page. Whether its rules block sites by category, such as adult sites, depends on the server:

- **If it has fetched the lists of sites**, they do. The page says what is on the list. The first fetch starts with the
  server and takes a minute or so.
- **If it has none**, the rules block nothing by category. The steps below do. See
  [Lists that the server fetches](#lists-that-the-server-fetches).

Rules keep the list that they were signed with, so new sites are blocked only once somebody signs rules with a newer
list. See [Change or renew the rules](#change-or-renew-the-rules).

The moderator's computer needs `vigilctl`, from [step 1](#get-the-program). They also need the ID of the protected
person, which starts with `usr_`. If the key is in a password manager,
[`--key-cmd`](./signing-key-storage.md) reads it from there. If it is on paper, they type it into a text file that only
they can read, here `signing-key.txt`.

1. Write the rules, starting from the profile `standard`, `strict` or `focus`:

   ```sh
   vigilctl init-policy --profile standard --user-id usr_... --out rules.toml
   ```

2. Download the lists of sites that these rules need. This also writes the rules again, together with the list:

   ```sh
   vigilctl fetch-lists --policy rules.toml --policy-out rules-next.json --out lists.blk
   ```

3. Read `rules-next.json`. To block or allow a single site, write it into `deny` or `allow` under `domains`. Put `*.`
   in front: `*.example.com` covers `example.com` and everything below it, and `example.com` covers only that exact
   name, so `www.example.com` stays as it was. Then sign the file:

   ```sh
   vigilctl sign-policy --policy rules-next.json --key signing-key.txt \
     --category-list lists.blk --out rules.signed.json
   ```

4. In the console, under **Publish Signed Rules**, choose `rules.signed.json` and `lists.blk`. The page says in plain
   words what the rules do. Then press **Publish Rules**.

Keep `rules-next.json` and `rules.signed.json` for the next change. Delete `signing-key.txt` if the key is also stored
elsewhere.

Now set up the first device. The console writes its settings under **Add a Person or a Device**, and the
[guide for its platform](./README.md#hardening--deployment-guides) says how to install the client. Afterwards **Is Protection
Working?** in the console says whether the device reported, uses the rules and filters.

### Lists that the server fetches

- **Whom it contacts:** `nsfw.oisd.nl` and `raw.githubusercontent.com`, over HTTPS. That is where the
  [publishers](../data/list-sources.toml) keep the lists.
- **How often:** once a week. If a list could not be fetched, the server tries again after a day. A server that never
  had a list does not wait that long: it tries again after 5 minutes, then after 10, 20 and so on, up to once a day.
- **What they learn:** the address of your server, and that it fetches these lists. Nothing about a user is sent.
- **Licences:** your server passes the lists on to devices. Some are under the GPL-3.0, others under the Unlicense or
  CC0-1.0. The page `/lists` of your server has the licence, the credits and the original texts that the GPL asks for. Leave it
  reachable.
- **Room:** a list takes about 30 MB in the database, and a few weeks of them are kept. So each daily backup can grow to about
  90 MB, and 30 of them to almost 3 GB. While it makes a list, the server needs about 110 MB of memory.

**To turn it off**, add `--fetch-lists false` where `--public-address` is: in the service file, or in `VIGIL_SERVER_OPTIONS` with
the package. Then restart the server. It contacts none of them any more, and a list that it has already gets old. The
moderator then makes lists with `vigilctl fetch-lists`, as above.

**Whether it works** is on the [operator's page](#watch-it), under **Lists of sites**: how old the oldest list is, and which
one could not be renewed and why. A failed fetch stops nothing else, and the last good list stays in use. The log has it too:

```sh
sudo journalctl -u vigil-server | grep -E 'lists? of sites'
```

### Change or renew the rules

**Rules end 90 days after they were made.** A device keeps the ones it has. A new device cannot join with rules that have
ended: the server refuses it and says that the moderator has to publish new ones. The enrollment token is not used up, so
the setup works with the same token once they are published, if the token has not expired by then. The lists of sites also grow old. So the moderator publishes new rules at least every 90 days, better every
month. The console says under **Rules to Renew** when it is time.

**Without a terminal**, if only the dates and the list of sites should be new: in the console, under **Publish Signed Rules**,
follow the link **Renew rules that you signed**. Choose the last signed file, read what is different, enter the key, and
publish the new file. If you lost that file, save the copy under **What Changed in the Rules** in the console. The list is renewed only if the server [fetches lists](#lists-that-the-server-fetches).

**With `vigilctl`**, also to change something:

1. To change something, edit `rules-next.json` in a text editor. To only renew the rules, leave it as it is.
2. Fetch the lists again. This also gives the rules the next version, a new ID, and an end 90 days from now:

   ```sh
   vigilctl fetch-lists --policy rules-next.json --policy-out rules-new.json --out lists.blk --ttl-days 90
   ```

   Without `--ttl-days` the rules end when the old ones do, and the command says when that is.

3. Sign the result. `--replaces` shows first what the new rules loosen and tighten:

   ```sh
   vigilctl sign-policy --policy rules-new.json --key signing-key.txt \
     --category-list lists.blk --replaces rules.signed.json --out rules-new.signed.json
   ```

4. Publish `rules-new.signed.json` and `lists.blk` in the console. Then rename the two new files to `rules-next.json`
   and `rules.signed.json`, ready for the next time.

The table of devices in the console shows the new version once a device uses it, which can take 15 minutes.

To change only time limits for apps, no text editor is needed. Choose `rules.signed.json` in the console under **Time
Limits for Apps**. The page changes the limits, shows what gets looser and stricter, and gives you a new file and the
command that signs it. This keeps the end date, so it does not renew the rules. Then rename the two new files as in step 4.

### Check the server's list

An ally who uses the list that the server fetched can check it on their own computer. This needs `vigilctl` and no key:

1. Open the page `/lists` of the server, and save the newest list. The browser calls it `server-lists.blk`.
2. Make a list from the same sources:

   ```sh
   vigilctl fetch-lists --out own-lists.blk
   ```

3. Compare the two. `--policy` takes the signed rules, and refuses the comparison if they name another list:

   ```sh
   vigilctl compare-lists --list server-lists.blk --own own-lists.blk --policy vigil-rules.signed.json
   ```

It says for each category how many sites only one of the lists blocks. A few are normal, because the sources change every
day. It warns if more than a tenth differ, or if the list blocks a place to get help. `--examples 10` names some of the
sites, which can be explicit.

## 5. Back up

A backup has three parts. The key file is kept in another place than the others:

| What | How often | Where |
| --- | --- | --- |
| The key file, `vigil.db.keys` | Once, and after `replace-lost-keys` | A password manager or a sealed envelope |
| The database, `vigil.db` | Every day | Another computer, encrypted |
| The [list of deleted records](./architecture/server.md#the-list-for-backups), `vigil.db.deletions` | With each copy of the database | Beside it. The newest one is enough |

**Never copy `vigil.db` with `cp` while the server runs.** The latest entries are in a second file beside it, and
would be missing. The script below asks SQLite for a complete copy, checks it, and deletes copies older than 30 days:

```sh
sudo tee /usr/local/bin/vigil-backup > /dev/null <<'EOF'
#!/bin/sh
set -eu
umask 077
db=/var/lib/vigil-server/vigil.db
dir=/var/backups/vigil-server
copy="$dir/vigil-$(date -u +%Y%m%dT%H%M%SZ).db"
sqlite3 -readonly -cmd '.timeout 10000' "$db" ".backup '$copy.partial'"
test "$(sqlite3 "$copy.partial" 'PRAGMA integrity_check')" = ok
mv "$copy.partial" "$copy"
find "$dir" -name 'vigil-*.db' -mtime +30 -delete
echo "saved $copy"
EOF
sudo chmod 0755 /usr/local/bin/vigil-backup
sudo install -d -m 0700 -o vigil-server -g vigil-server /var/backups/vigil-server
```

Run it every day:

```sh
sudo tee /etc/systemd/system/vigil-backup.service > /dev/null <<'EOF'
[Unit]
Description=Back up the Vigil database

[Service]
Type=oneshot
User=vigil-server
ExecStart=/usr/local/bin/vigil-backup
EOF
sudo tee /etc/systemd/system/vigil-backup.timer > /dev/null <<'EOF'
[Unit]
Description=Back up the Vigil database every day

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now vigil-backup.timer
```

Make one now and look at the result. The server keeps running:

```sh
sudo systemctl start vigil-backup
sudo journalctl -u vigil-backup -n 5 --no-pager
sudo ls -l /var/backups/vigil-server
```

The console tells every moderator when the last backup was made, under **Backup of the Server**. It warns when that is
more than two days ago, or when the server knows of none.

After four days without a new backup, every moderator gets one message through their alert channels. It says that this is
about the server and not about a person, and asks them to tell you. They get one more when backups run again. A channel
that takes only more severe alerts than `WARN` gets neither. A server that was off for more than four days can send both
after it starts.

For all of this, the service file has the line `--backup-dir /var/backups/vigil-server`. An installation from before that
option needs it added, on a line before the last option, with a `\` at the end. Then run `sudo systemctl daemon-reload` and
`sudo systemctl restart vigil-server`.

The server looks only at the names, sizes and times of the copies. It also saves the list of deleted records there, so the service
file needs the line `ReadWritePaths=-/var/backups/vigil-server`. **Add it to an older one** in the same way. Without it, the page of
the operator says that the list is not with the backups. If the console does not know of a backup that is there,
`sudo journalctl -u vigil-server | grep backup` says why. **A recent copy can still be one that does not work**, so
[practise a restore](#6-practise-a-restore).

### Keep a copy somewhere else

A copy on the same disk is lost with the disk. At least once a week, encrypt the latest one and move it to another
computer. The records in it are personal, so do not store it unencrypted. `gpg` asks for a passphrase, which belongs
in your password manager. Without the first line it often cannot ask, and says `Inappropriate ioctl for device`:

```bash
export GPG_TTY=$(tty)
LATEST=$(sudo ls /var/backups/vigil-server | grep '\.db$' | tail -n 1)
sudo cat "/var/backups/vigil-server/$LATEST" |
  gpg --symmetric --cipher-algo AES256 --output "$HOME/$LATEST.gpg"
```

Copy the `.gpg` file away, for example with `scp`, and `/var/backups/vigil-server/vigil.db.deletions` with it. That small file has random IDs
and dates and no names. Without it, a restore can bring back a record that was deleted. Always keep the newest one.

To open the copy later, in a directory that only you can read:

```sh
umask 077
gpg --output vigil-restored.db --decrypt vigil-20260101T000000Z.db.gpg
```

### Save a log checkpoint

A *checkpoint* is a small signed file that later proves that nobody changed the server's log. It is worth something
only if the operator cannot change it, so **a moderator saves it**: in the console, under **Server Log Checkpoint**,
with **Save the latest checkpoint**. Do this about once a month. A new server offers the first one within a minute or
two of the first user being created, and later ones at most once an hour.

Once, at the beginning, the moderator also saves the server's public key:

```sh
curl -fsS https://vigil.example.org/api/v1/health | jq -r .server_pk_b64 > vigil-server.pub
```

### How long data is kept

| Option | Data | Days if you do not say | At least |
| --- | --- | --- | --- |
| `--usage-retention-days` | Time in apps | 90 | 1 |
| `--heartbeat-retention-days` | Heartbeats, the regular reports of a device | 90 | 30 |
| `--entry-retention-days` | Events, check-ins, answered requests and suggestions, and most log entries | 365 | 180 |

[Some of it stays longer](./architecture/server.md#what-is-deleted-on-schedule), and silent periods have no end.

- **A shorter time applies 14 days after the server started with it**, and everybody on the server is told. To take it back, start the server with the
  earlier number before that. Then nothing is deleted earlier, and everybody is told that too.
- **After an update from a version that kept events and check-ins for good**, this happens by itself. Nothing older is deleted in the first 14 days. If
  you want to keep more, choose a longer time before that. What is deleted cannot be brought back.
- **Is there a court case or an investigation, or do you expect one?** [Set a hold](#keep-everything-for-a-court-case) first.
- Copies in backups stay until the backup is deleted.
- No lawyer has checked these times ([#690](https://github.com/exokomodo/vigil/issues/690)). A law can require longer or shorter ones.

### Keep everything for a court case

If there is a court case or an investigation about a person on this server, or you expect one, **delete nothing and ask a lawyer**.
Then stop the deletion on schedule for that person. The server may keep running:

```sh
sudo -u vigil-server vigil-server set-hold --db /var/lib/vigil-server/vigil.db --user usr_... --kind case
```

- `--kind case` is shown to the person and all their allies. `--kind order` is told to nobody. Use it only if an order forbids telling, and
  read there whom you may tell.
- It has no end date. `list-holds` shows all holds, and every 90 days it asks whether yours is still needed. Answer with `keep-hold --id hld_...`.
  Without an answer it stays.
- `end-hold --id hld_...` ends it, and nothing is deleted for another 30 days. An order needs `--order-has-ended` as well.
- **Do not show the list to anybody.** It also has the holds that people set themselves and that their allies may not know of. If you are an ally of
  somebody here, you see theirs too. Every answer about holds says that.

**Backups run out all the same.** The script above deletes copies older than 30 days. A hold does not change that, and older copies can have what was
deleted before the hold. So take one copy out of the rotation by hand, and encrypt it like the others:

```sh
sudo install -d -m 0700 /var/backups/vigil-server-kept
sudo cp /var/backups/vigil-server/vigil-<date>.db /var/backups/vigil-server-kept/
```

If you ever restore a backup from before the hold, set the hold again before you start the server.

### Delete a person's record

**No lawyer has checked this part of Vigil yet.** Until one has, only the household that develops Vigil should use it
([#690](https://github.com/exokomodo/vigil/issues/690)). A law can require that you keep something, or that you delete it.

A person does this on their own page, under **Delete Your Record**. Use the command only for somebody who cannot, and ask them for it in writing. Allies cannot do it.

```sh
sudo -u vigil-server vigil-server delete-record --db /var/lib/vigil-server/vigil.db --user usr_... --no-court-case
```

- **Is there a court case or an investigation, or do you expect one? Then do not run it.** [Set a hold](#keep-everything-for-a-court-case) and ask a
  lawyer. `--no-court-case` is your statement that there is none.
- It refuses while a device of the person is not released, a code to set up a device is open, a request waits for signatures, or a hold is on or ended less than
  30 days ago. **It names a hold that nobody else may know of, so do not pass on what it says.**
- All allies of the person who have alerts switched on get a message, the others see it when they sign in, and the person gets an email if the server has a mail account and their address. The running server does that, and it deletes after 14 days in
  which it was running. A server that is off tells nobody and deletes nothing.
- `cancel-deletion --user usr_...` cancels it until then, also if the person asked for it. Everybody is told that it was called off, and not by whom.
- **One year after the last device of a person was released, the server starts the same deletion by itself**, with the same messages and 14 days. The person can cancel it on
  their page and you with `cancel-deletion`. Then the record stays for another year. If it has to stay for a court case, set a hold instead. The year cannot be changed.
- **Your backups still have the record.** The script above deletes them after 30 days. Delete by hand the copies that you made yourself, unless a law says that you have to
  keep them. After you [restore an older one](#restore-for-real), the server deletes the record again, if it has [the list of deletions](./architecture/server.md#the-list-for-backups).

### Delete an ally's account

**No lawyer has checked this part of Vigil yet**, as for [a person's record](#delete-a-persons-record). Allies do this themselves, in the console under **Delete your
account**. Use the command only for one who does not answer:

```sh
sudo -u vigil-server vigil-server delete-ally --db /var/lib/vigil-server/vigil.db --email ally@example.org --no-court-case
```

- **`--no-court-case` is your statement** that there is no court case and no investigation about anybody the ally helped. Otherwise ask a lawyer.
- It refuses while [somebody needs the account](./architecture/server.md#deleting-an-allys-account), for example because a device still trusts the ally's key. It says
  what has to be handed over first. **It also names a hold that nobody else may know of, so do not pass on what it says.**
- The ally, the people they help and the other allies are told, and the account goes after 14 days in which the server was running.
- `cancel-ally-deletion --email ally@example.org` cancels it until then.
- **Your backups still have the account**, as they have a deleted record.

## 6. Practise a restore

Do this once after installing, then twice a year. It does not disturb the running server. **An untested backup is a
hope, not a backup.**

You need the key file from your password manager and a backup. For the last check, you also need `vigil-server.pub`
and a checkpoint that was saved **before** the backup was made.

Copy `vigil-server.pub` and `vigil-log-checkpoint.json` to the server, into the directory that your terminal is in. `ls`
should list both. Then put everything in a new directory. If you take the backup from another computer, name that file instead:

```bash
DRILL=/var/lib/vigil-drill
LATEST=$(sudo ls /var/backups/vigil-server | grep '\.db$' | tail -n 1)
own=(-o vigil-server -g vigil-server)
sudo install -d -m 0700 "${own[@]}" "$DRILL"
sudo install -m 0600 "${own[@]}" "/var/backups/vigil-server/$LATEST" "$DRILL/vigil.db"
sudo install -m 0600 "${own[@]}" vigil-server.pub vigil-log-checkpoint.json "$DRILL/"
sudo install -m 0600 "${own[@]}" /dev/null "$DRILL/vigil.db.keys"
sudo -u vigil-server tee "$DRILL/vigil.db.keys" > /dev/null
```

The last command waits. Paste the line from your password manager, press Enter, then Ctrl-D.

Check the log. It should print `"valid": true`, and as the `result` that no entry is missing. If it says that the log is not
complete, [a deletion removed entries](./architecture/trust-and-keys.md#what-the-log-chain-proves):

```sh
sudo -u vigil-server vigilctl verify-log --db "$DRILL/vigil.db" \
  --checkpoint "$DRILL/vigil-log-checkpoint.json" --server-key "$DRILL/vigil-server.pub"
```

Then see whether a server accepts the copy. **Never start a copy with network access.** It would think that every
device has been silent since the backup, and alert every moderator. `unshare --net` gives it a network with nobody
on it:

```sh
sudo unshare --net sh -c '
  ip link set lo up
  setpriv --reuid=vigil-server --regid=vigil-server --init-groups \
    vigil-server --listen 127.0.0.1:8080 --db "$1/vigil.db" &
  curl -sS --fail-with-body --retry 5 --retry-connrefused http://127.0.0.1:8080/api/v1/health/ready | jq
  kill $!; wait
' drill "$DRILL"
```

It should print `"status": "ok"`. A copy that does not match its keys is refused instead. The log can also say that the list of deletions was
lost, because the drill has none. Delete the copy:

```sh
sudo rm -r "$DRILL"
```

## Restore for real

What happened after the backup is lost. Devices reconnect by themselves, without being set up again.

On a new computer, first do [step 1](#1-install-the-server) and [step 2](#2-put-https-in-front), with the same domain
name. **Make sure the old server cannot come back**, because devices must not talk to two of them. Then, with the
decrypted backup in `vigil-restored.db`:

```bash
sudo systemctl stop vigil-server
sudo mv /var/lib/vigil-server /var/lib/vigil-server.before-restore
own=(-o vigil-server -g vigil-server)
sudo install -d -m 0700 "${own[@]}" /var/lib/vigil-server
sudo install -m 0600 "${own[@]}" vigil-restored.db /var/lib/vigil-server/vigil.db
sudo install -m 0600 "${own[@]}" /dev/null /var/lib/vigil-server/vigil.db.keys
sudo -u vigil-server tee /var/lib/vigil-server/vigil.db.keys > /dev/null
```

Paste the key line, press Enter, then Ctrl-D. Check the log before the server starts. As in the drill, this needs
`vigil-server.pub` and `vigil-log-checkpoint.json` in the directory that your terminal is in:

```bash
data=/var/lib/vigil-server
sudo install -m 0600 "${own[@]}" vigil-server.pub vigil-log-checkpoint.json "$data/"
sudo -u vigil-server vigilctl verify-log --db "$data/vigil.db" \
  --checkpoint "$data/vigil-log-checkpoint.json" --server-key "$data/vigil-server.pub"
sudo rm "$data/vigil-server.pub" "$data/vigil-log-checkpoint.json"
```

**Put the newest list of deleted records and accounts back**, or what was deleted comes back with the backup. On the same computer, the server
finds it in `/var/backups/vigil-server` by itself. On a new one, take the copy that you keep with the backups, and never one that is
only as old as the backup:

```bash
sudo install -m 0600 "${own[@]}" vigil.db.deletions /var/lib/vigil-server/vigil.db.deletions
```

The server deletes them again before it answers anybody. An [ally's account](./architecture/server.md#the-list-for-backups) stays if the restored database still
needs it. Hand over what it needs, and restart the server.

Then start the server:

```sh
sudo systemctl start vigil-server
curl -sS --fail-with-body --retry 5 --retry-connrefused http://127.0.0.1:8080/api/v1/health/ready | jq
```

If your checkpoint is newer than the backup, `verify-log` says that `the log ends at entry …, but the checkpoint covers
… entries`. That is expected, because later entries are lost. Check with an older checkpoint as well, because any other
message means that the log was changed or damaged.

Afterwards:

- **Look whether the list was there.** `sudo journalctl -u vigil-server | grep 'list of deletions'` says it if it was lost, and so does the
  [page of the operator](./architecture/server.md#the-list-for-backups). Then look for a newer one, and restart the server with it.
- **Expect alerts.** Every device looks silent since the backup until its next heartbeat. The console shows
  [how much of that was the server](./architecture/server.md#server-downtime).
- **Tell the moderators which day you went back to.** They have to repeat what they did since: published rules,
  grants, new accounts, alert channels and new devices. A device released since then is expected again, and will be
  reported as missing.
- **On a new computer, set up again what no backup holds:** the [daily backup](#5-back-up), the
  [mail account](#add-the-protected-person-and-an-alert-channel) if the server had one, without which nobody gets alerts by
  email, and any option that you had added to the service file. Step 1 also made a new bootstrap token. It does nothing, because the accounts are back,
  so [remove it](#remove-the-bootstrap-token).
- **Clean up.** Delete `vigil-restored.db`, and once you are sure, `/var/lib/vigil-server.before-restore`.

## Release a device

A release ends the protection of a device for good and puts its settings back. It takes the signatures of two of the
people whose keys the device learned at its setup. Both sign in their own browser, with their own signing key. Talk with the person whose device it is first, and press nobody to sign.

1. **The first person** opens the console and goes to **Release a Device**. They choose the device and press
   **Open the Page for Signing**. There they write the reason, which the other moderators can read, enter their signing key and
   save the file. Back in the console they choose that file and press **Ask for This Release**. The other moderators get an alert that a release is waiting. It waits for 24 hours.
2. **The second person** signs in with their own account. The same place in the console shows the release and why it was
   asked for. They save the message, open the page for signing and choose that file there. They compare the device, the person
   and the reason with the console, enter their signing key and save the signed file. Back in the console they choose it and
   press **Sign This Release**.

**The page for signing cannot send the key**, but the server delivers the page. Whoever runs the server could change it to keep the
key. Somebody who does not trust them opens **Or sign with vigilctl on your own computer** instead, and uses the command there.

If somebody cannot sign, the console says why. Once both have signed, the device ends its protection after its next
report, which can take 15 minutes. It then shows as **Released**.
[After a release](./linux-hardening.md#7-after-a-release) says what a Linux computer looks like afterwards.

### Change who can release a device

Do this to add a third key holder, or to remove somebody who no longer helps. Everybody who is added needs an account with a role
for the person first, [as a second moderator](#add-a-second-moderator) gets one, because they have to sign too.

1. **Ask the new person for their public key**, face to face or in a call. It has 43 characters.
2. **One of the present key holders** opens **Change Who Can Release a Device** in the console and chooses the device. They untick
   whoever should go, paste the new public key and choose how many signatures a release needs. The console says what that changes.
   They sign it on the page for signing, as for a release, and press **Ask for This Change**.
3. **The others sign**, each in their own account: as many of the present key holders as a release needs, and everybody who is
   added. The console says whose signature is missing. It waits for 24 hours.

The device takes over the change at its next report. Releases that were signed before no longer count. If it had only one key
holder, it accepts no release for 14 days.

### Release a device from the command line

The same steps without the console:

1. **The first person** [signs in on the command line](#sign-in-on-the-command-line) and finds the ID of the device:

   ```bash
   api /api/v1/mod/devices | jq -r '.[] | "\(.id)  \(.name)  \(.deadman_state)"'
   ```

2. They put that ID in the first line, sign the release and send it. Everybody involved can read the reason:

   ```bash
   DEVICE_ID=dev_...
   HOLDERS=$(api "/api/v1/mod/devices/$DEVICE_ID/key-holders" | jq .version)
   vigilctl sign-release --device-id "$DEVICE_ID" --holders-version "$HOLDERS" \
     --reason "The computer is being sold" --key signing-key.txt --out release.json
   jq '{envelope: .}' release.json | api "/api/v1/mod/devices/$DEVICE_ID/unenroll-quorum" -d @- | jq .quorum
   ```

   The other moderators get an alert that a release is waiting. It waits for 24 hours.

3. **The second person** signs in with their own account and looks at what is waiting:

   ```bash
   api /api/v1/mod/quorum | jq '.[].request | select(.status == "pending")'
   ```

4. They put the `id` of that request in the first line and sign it too. `vigilctl cosign` first says which device it is
   and why:

   ```bash
   REQUEST_ID=...
   api /api/v1/mod/quorum | jq --arg id "$REQUEST_ID" '.[] | select(.request.id == $id) | .envelope' > release.json
   vigilctl cosign --envelope release.json --key signing-key.txt --out release-both.json
   jq '{envelope: .}' release-both.json | api "/api/v1/mod/quorum/$REQUEST_ID/approve" -d @- | jq .quorum.status
   ```

   It should print `"approved"`.

## Accounts and keys

### The server's key file is lost

The server then refuses to start: `the key file … does not exist, but this database was created with server keys`.
Look for a copy first, in your password manager and your backups. Putting it back fixes everything:

```bash
sudo install -m 0600 -o vigil-server -g vigil-server /dev/null /var/lib/vigil-server/vigil.db.keys
sudo -u vigil-server tee /var/lib/vigil-server/vigil.db.keys > /dev/null
sudo systemctl restart vigil-server
```

Paste the line, press Enter, then Ctrl-D.

**Only if there is no copy**, give the database new keys. Records are kept, but every alert channel has to be saved
again and every device set up again. Read [Lost keys](./architecture/trust-and-keys.md#lost-keys) first.

1. Stop the server and make a backup:

   ```sh
   sudo systemctl stop vigil-server
   sudo systemctl start vigil-backup
   ```

2. If a wrong key file is there, move it away:

   ```sh
   sudo mv /var/lib/vigil-server/vigil.db.keys /var/lib/vigil-server/wrong.keys
   ```

3. Create the new keys and start the server:

   ```sh
   sudo -u vigil-server vigil-server replace-lost-keys --db /var/lib/vigil-server/vigil.db
   sudo systemctl start vigil-server
   ```

   It prints how many channels and devices are affected.

4. **Save the new key file** in your password manager, as in
   [step 1](#save-the-servers-keys-now). The moderators save the new `vigil-server.pub`, and
   keep the old one for their older checkpoints.

5. **Every moderator saves their alert channels again.** Until then they get no alerts. After
   [signing in on the command line](#sign-in-on-the-command-line), list them:

   ```bash
   api /api/v1/mod/alerts/channels | jq
   ```

   For one of the kind `server_email`, ask for a new code in the console under **How Alerts Reach You**, then turn the old
   one off. Save every other one whose `status` is `unusable` with its `id` and all of its settings. For ntfy, with your own topic:

   ```bash
   jq -n --arg id "chn_..." --arg topic "vigil-..." \
     '{id: $id, kind: "ntfy", min_severity: "INFO",
       config: {base_url: "https://ntfy.sh", topic: $topic}}' |
     api /api/v1/mod/alerts/channels -X PUT -d @- | jq
   ```

6. **Set up every device again**, with a new enrollment token from its moderator. The guide for each platform says
   how. The old entry of each device stays and is reported as missing.

### A user has no moderator

This happens with databases from old versions. List such users, and the moderators you could choose from:

```sh
sudo -u vigil-server sqlite3 -readonly /var/lib/vigil-server/vigil.db \
  "SELECT id, display_name FROM users WHERE id NOT IN (SELECT user_id FROM moderator_assignments
   WHERE role IN ('primary', 'backup', 'quorum_cosigner'));
   SELECT id, email FROM moderators;"
```

Ask the user whom they want, then name that moderator. The server can keep running:

```sh
sudo -u vigil-server vigil-server assign-primary --db /var/lib/vigil-server/vigil.db \
  --user usr_... --moderator mod_...
```

The command [refuses a user who has a moderator](./architecture/trust-and-keys.md#a-user-without-a-moderator), so it
cannot be used to take someone over. The change is written to the log.

### A moderator forgot their password

**If they still have their signing key**, they need nothing from you. In the console, under **Forgot your password?**,
they get a challenge, sign it on their own computer with the command that the page shows, and choose a new password.

**If they lost the key as well**, you can create a code that lets them choose a new password. Whoever has the code can
get into their account, so check in person or by phone that it is really them who asked. The server has to be running:

```sh
sudo -u vigil-server vigil-server create-recovery-code --db /var/lib/vigil-server/vigil.db \
  --email ally@example.org
```

Give them the code in person. They enter it under **Forgot your password?** with their email address. It starts to
work 24 hours after the server has sent alerts about it, and ends 3 days after you created it. If they still can sign in,
they can cancel it by changing their password.

The server does not keep this quiet. It [tells](./architecture/server.md#who-is-told) the moderator, the user and the
user's other moderators that you created the code, and again when it is used. Tell them yourself as well: an alert
can [fail to arrive](./architecture/trust-and-keys.md#recovering-a-moderators-sign-in). If you are the person being
protected, do not create one: ask somebody else to run the server.

**With the new password**, codes that the moderator made and nobody used [stop working](./architecture/server.md#unused-codes-end-with-a-change-of-the-sign-in):
sign-in codes, enrollment tokens and Apple MDM profiles. They make new ones. The same happens when they change their
password while they are signed in.

A new password does not bring back a lost key. That has [a section of its own](#a-moderator-lost-their-signing-key).

### Turn off a moderator's sign-in

Do this when somebody else may be using a moderator's account, or when a moderator should no longer have access. Sign in to
the [operator page](#watch-it), find them under **Moderators** and choose **Turn Off**. They are signed out
everywhere, and neither their password nor their key lets them in. **Turn On** undoes it, and the old password works again.

- **Devices do not change.** They keep their rules, and the moderator still gets alerts.
- **Codes that nobody used stop working**, such as a sign-in code for a person or an enrollment token. Another moderator can
  make a new one. People who are signed in stay signed in.
- **Nobody takes over.** If no other moderator can act for a person, their requests wait. Ask the moderators first who else can.
- **It is not quiet.** The moderator, the people they help and those people's other moderators
  [are told](./architecture/server.md#turning-off-a-moderators-sign-in). Tell them why yourself, because the message cannot.
- **If somebody else knew the password**, have the moderator [choose a new one](#a-moderator-forgot-their-password) as soon as
  their sign-in is on again.
- **After you restore a [backup](#5-back-up)** that is older than the change, look at the list again. The backup has the sign-in
  as it was then.

### A moderator lost their signing key

The devices that trust this key obey no other, and the key
[cannot be replaced](./architecture/trust-and-keys.md#moderator-signing-key). Protection and reporting continue, but
nobody can change the rules. Look for the printed recovery sheet and the password manager entry first. If it is
really gone:

1. Create a new account with a new key and another email address, [through an invitation](#add-a-second-moderator). A moderator who still can
   act for the user gives it a role.
2. Release each device. Two of its other key holders
   [sign the release](#release-a-device) together.
3. Set each device up again with an enrollment token from the new account, and name the new key holders.

If fewer than two of a device's key holders still have their keys, the device
[cannot be released](./architecture/trust-and-keys.md#who-can-release-a-device). It keeps its last rules and keeps
reporting.

## Upgrade

Read the release notes and [Upgrades and version support](./upgrades.md) first. The short version: one release at a
time, server first, then `vigilctl` and the devices, and never back to an older version.

1. Build the new version, but do not install it yet. This assumes that you built the old one in your home directory.
   Write down the last line, as at the first installation. Once you use released versions, download and check the new one
   as in [step 1](#get-the-program) instead:

   ```sh
   cd ~/vigil
   git pull
   rustup update stable
   cargo build --release --locked -p vigil-server -p vigil-cli
   git rev-parse HEAD
   ```

2. In the same directory, make a backup, keep the old program, and swap:

   ```sh
   sudo systemctl stop vigil-server
   sudo systemctl start vigil-backup
   sudo cp -p /usr/local/bin/vigil-server /usr/local/bin/vigil-server.old
   sudo install -m 0755 target/release/vigil-server target/release/vigilctl /usr/local/bin/
   sudo systemctl start vigil-server
   curl -sS --fail-with-body --retry 5 --retry-connrefused http://127.0.0.1:8080/api/v1/health/ready | jq
   ```

3. Sign in to the console and check that devices report again.

If the new version does not start, read `sudo journalctl -u vigil-server -n 50`. A failed upgrade leaves the database
as it was, so you can put `vigil-server.old` back. If the new version did start and you still want to go back, restore
the backup too, and lose what came after it. The old version refuses the upgraded database if its schema version was
raised. Between two builds of the same release it may start instead, and then ignores what only the new version knows.

Keep the operating system up to date as well. On Ubuntu, `unattended-upgrades` installs security fixes by itself.

## Watch it

**The server cannot tell you that it is down.** Use an uptime monitor on *another* computer or a monitoring service,
and let it fetch this address every few minutes. Anything but status 200 means that something needs attention:

```text
https://vigil.example.org/api/v1/health/ready
```

The answer names the check that failed. [Health and metrics](./architecture/server.md#health-and-metrics) explains
each one. Neither this address nor the metrics say anything about a person.

For more detail, read the metrics on the server itself, or point Prometheus at them with the token as bearer token:

```bash
curl -fsS http://127.0.0.1:8080/api/v1/metrics \
  -H @<(printf 'Authorization: Bearer %s\n' "$(sudo cat /etc/vigil-server/metrics-token)")
```

To see the main points on a page instead, sign in at `/operator` with your [operator account](#create-an-operator-account).

In the metrics, look at these first:

- `vigil_alert_deliveries_total` with `failed` or `dropped` above 0: moderators missed alerts.
- `vigil_devices` with `missing` or `tamper_suspected` above 0: a moderator should be dealing with it.
- `vigil_deadman_sweep_failures_total` above 0: the check for silent devices failed.
- `vigil_last_backup_timestamp_seconds` more than two days ago, or absent: the [backup](#5-back-up) does not run, or the
  server cannot see it. After four days, moderators get [a message](#5-back-up) about it.

Once a month: look at the [backup](#5-back-up), at free disk space with `df -h`, and ask each moderator whether they
still get alerts and have saved a checkpoint.

## When something goes wrong

Start with the server's own messages:

```sh
systemctl status vigil-server --no-pager
sudo journalctl -u vigil-server -n 50 --no-pager
```

### The server does not start

| Message | What to do |
| --- | --- |
| `Unable to locate executable '/usr/local/bin/vigil-server'`, or `status=203/EXEC` | The program is not installed, or was built for another kind of processor. Do [Get the program](#get-the-program) again. The server starts by itself a few seconds later |
| `Address already in use` | Another program uses port 8080. `sudo ss -ltnp 'sport = :8080'` shows which. Stop it, or change `--listen` and the address in the proxy |
| `the key file … does not exist, but this database was created with server keys` | [The key file is lost](#the-servers-key-file-is-lost) |
| `the key file … does not match this database` | The key file belongs to another database. Put the right one back |
| `the key file … has mode …, so other accounts can access it` | `sudo chmod 600 /var/lib/vigil-server/vigil.db.keys` |
| `cannot read the key file …: Permission denied` | `sudo chown -R vigil-server: /var/lib/vigil-server` |
| `this database was written by a version of vigil-server that did not store its keys` | It comes from 0.2.0 or earlier. See [From 0.2.0](./upgrades.md#from-020) |

### The uptime monitor reports the server

While the server is down, **nobody is told about any device**. Devices go on filtering by the rules they have and send
their reports later. So fix the server first and look at devices afterwards.

1. Open the address of the monitor in a browser. If nothing answers, or with 502, go to
   [The website shows an error](#the-website-shows-an-error).
2. If it answers with `"status":"degraded"`, look for the check that is not `ok`:

   | Check | What to do |
   | --- | --- |
   | `database` | See whether [the disk is full](#the-disk-is-full), then restart the server |
   | `server_keys` | The database no longer fits the keys. [Restore](#restore-for-real) the last backup |
   | `deadman_sweep` | Silent devices are not being noticed. See whether the disk is full, then restart the server |
   | `alert_delivery` | Alerts are not being sent. Restart the server |

3. To restart it, and to see whether that helped:

   ```sh
   sudo systemctl restart vigil-server
   curl -sS --fail-with-body --retry 5 --retry-connrefused http://127.0.0.1:8080/api/v1/health/ready | jq
   ```

4. Tell the moderators from when until when the server was down, and that they may get alerts for
   [every device at once](#every-device-was-reported-missing-at-once).

### The website shows an error

- **502 Bad Gateway:** the proxy works, the server does not. See above.
- **No connection, or a certificate warning:** check that the domain points to this computer, that ports 80 and 443
  are open, and what `sudo journalctl -u caddy -n 50` or `sudo certbot certificates` says.

### Every device was reported missing at once

The server, its internet connection or the proxy was down, not the devices. After a long stop, the first check can
alert for all of them. Tell the moderators. **Silent Periods** in the console shows the time as
[server downtime](./architecture/server.md#server-downtime) once a device reports again. If only the connection was
down, the server kept running and cannot know this, so the console does not show it.

### One device is missing or stuck

**Missing** means that the device has sent nothing for longer than its rules allow, 4 hours with the `standard` profile.
The alert says `Device missed its heartbeat deadline`. In order:

1. Did the server itself run? If [the server was down](#the-uptime-monitor-reports-the-server), or many devices are
   missing, the cause is there. **Silent Periods** in the console shows how much of the silence was the server.
2. Is the device switched on and online? It becomes **Healthy** or **Degraded** with its next report, which can take as
   long as the time between two reports, 15 minutes with `standard`.
3. Is its clock right? The server refuses a device whose clock is
   [more than 15 minutes off](./architecture/protocol.md).
4. Is the client running? On Linux, `systemctl status vigil-daemon` shows it, and
   `sudo journalctl -u vigil-daemon -n 20` the reason if not. `sudo systemctl start vigil-daemon` starts it again.

If nothing explains it, the moderator should ask the user. A missing device is what switching Vigil off looks like,
and it cannot be dismissed. The alert repeats every day until the device reports or is released. When the device is
back, **Silent Periods** keeps the time for good, with the likely cause.

The other states that need a look:

- **Setup did not finish:** the device was added and never sent a report, so it is not protected. A new device shows
  this until its first report. If it stays, read what Vigil says on the device. On Linux,
  `sudo journalctl -u vigil-daemon -g 'did not finish'` shows it, with what to do next. It alerts like a missing device. A second setup with a new token makes an entry of its
  own. An ally who may act for the user can then press **Close this entry** on the old one, as long as nothing ever
  arrived from that device. The alerts stop, and the entry stays in the record with the ally's name. If the device
  reports after all, the entry opens again and every ally is told. After restoring the server from a backup, wait a day before you
  close anything, so that the devices that work have time to report.
- **Unknown:** the device did not say whether all of its protection works.
- **Degraded:** it reports, but part of the protection does not work. The console says which part.
- **Tamper suspected:** a report did not fit the ones before it. The moderator looks at the events in the console.
- **Released:** this is final. To protect the device again, set it up again.

[Device states](./architecture/server.md#device-states) has the exact rules.

### Devices are refused after a clock change

If **many** devices are refused at once, the server's clock is probably wrong. Check it, and switch on automatic
time:

```sh
timedatectl
sudo timedatectl set-ntp true
```

### Alerts do not arrive

The moderator opens **How Alerts Reach You** in the console, which lists their channels, tests them and turns them on. For
all settings, they [sign in on the command line](#sign-in-on-the-command-line) and use `api /api/v1/mod/alerts/channels | jq`:

- **`status` is `unusable`:** save the channel again, as after [lost keys](#the-servers-key-file-is-lost). If its `kind`
  is `server_email`, check that the server has its [mail account](#add-the-protected-person-and-an-alert-channel). If it
  has, ask for a new code in the console instead.
- **`enabled` is `false`, or `min_severity` is too high:** save it again with other settings.
- **All looks right:** [send a test](#add-the-protected-person-and-an-alert-channel). `sudo journalctl -u vigil-server | grep 'delivery failed'` shows failed deliveries. The most
  important alerts, such as a missing device or a release, are
  [sent again](./architecture/server.md#alerts-that-are-sent-again) for about three days. Others are not, but the events are in
  the console.
- **Saving is refused:** a service on your own network has to be
  [allowed by the operator](./architecture/server.md#where-alerts-may-go) with `--allow-alert-destination`.

### Port 53 is taken

That is not the server. `vigil-server` answers DNS only over HTTPS and never opens port 53. The client on a protected
computer does, and can collide there with `systemd-resolved` or another DNS program. See the
[guide for its platform](./README.md#hardening--deployment-guides).

### Sign-in says that whoever runs the server turned it off

You, or somebody else with an [operator account](#watch-it), [turned it off](#turn-off-a-moderators-sign-in). It is turned on in the same place.

### Sign-in says "too many failed sign-ins"

After ten wrong passwords for one account, sign-in is blocked for up to five minutes, even with the right password.
Wait. If you did not cause it, somebody is guessing. That does not
[affect sessions or alerts](./architecture/server.md#sign-in-attempts).

### The disk is full

`df -h` shows it. Most of it are heartbeats, which the server [deletes on schedule](#how-long-data-is-kept) after 90 days. The [lists of sites](#lists-that-the-server-fetches) are in the database and in
every backup. Move old backups to another computer or give the server more space. Do not delete anything in `/var/lib/vigil-server`.

### Something looks like a security problem

Do not open a public issue. [`SECURITY.md`](../SECURITY.md) says how to report it privately.

## What has been tested

In December 2026 the page was followed twice, against builds from source:

- **By its author**, on a clean Ubuntu 24.04 system.
- **From the first line to the last in a dry run separate from the writing**, in clean Debian 13 containers with
  `systemd`. The commands were run as they stand, except for the addresses of the stand-ins named below. What failed or was unclear
  is corrected on this page.

The dry run covered the installation with `rustup` and Caddy, three moderators with keys from the key setup page, a
protected person, rules published and renewed in the console, a Linux device, backup and encryption, the practice
restore, a real restore on a second computer, an upgrade from an older build with an older database, lost keys, and a
device that went silent. After the restore, the device reported again by itself. nginx was tried with a certificate made
for the test.

Later that month a household was played through on this page and the [Linux guide](./linux-hardening.md), in Debian 13
containers with the same stand-ins: three moderators, a setup that was refused and one that never finished, a request
and its approval, looser rules, a silent computer and its alerts, a release signed by two people, and an upgrade from a
build of the day before.

The Debian package came later. `make test/deb/server` installs, upgrades, removes and purges it in a Debian 13 container,
also with a database of release 0.2.0. `make test/arch/server` and `make test/rpm/server` run the same checks on the
Arch Linux and Fedora packages in containers, except for purging. Nobody has followed the page with any of them yet.

The [accounts](#3-create-the-accounts) were created in another way then. Nobody has followed the present steps from the first line to
the last.

**Not tested:**

- Anything that needs a public domain: a real certificate from Let's Encrypt, `certbot`, and a check from another
  network. The dry run used certificates of its own and other containers. The Linux device refuses such a certificate, so
  it reached the server without HTTPS.
- Delivery to `ntfy.sh`, and a mail account with a password. Local stand-ins took the alerts, and the mail one had no
  password or encryption.
- Downloading a release that this page can use, because there is none yet.
- nginx over IPv6, and `timedatectl set-ntp`.
- Setting up real devices again after lost keys.
- **The whole page by somebody who will run a server for their own group.**

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
