# Running a Vigil Server

This page is for whoever keeps a `vigil-server` running for a household, church or small group. It covers
installation, HTTPS, the first moderator, backups, recovery, upgrades and common problems. You need to be able to
open a terminal and paste commands. You do not need to know how Vigil works inside.

It covers the server only. To protect a computer or phone afterwards, use the
[guide for its platform](./README.md#hardening--deployment-guides), and check first
[what works there today](./architecture/platforms.md).

**This page has not yet been followed by someone who did not write it.** Its author ran the commands, with the
exceptions listed under [What has been tested](#what-has-been-tested). Please report steps that are unclear.

## Before you start

You need:

- **A computer that stays on**, with Ubuntu 24.04 or another Linux that uses `systemd`. A small rented server or a
  spare PC is enough. The commands were tested on Ubuntu 24.04, and use its package names.
- **A domain name** that points to that computer, such as `vigil.example.org`. Replace that name everywhere below.
- **Ports 80 and 443 open** from the internet, in your router and firewall. Do not open port 8080.

Decide who runs it:

- **Not the person being protected.** Whoever is an administrator on this computer can stop the server, and with it
  every alert.
- **Someone the group trusts with its records.** Most of what the server stores is
  [not encrypted](./architecture/trust-and-keys.md#server-key-and-master-key), so the operator can read it. Do not
  open the database out of curiosity, and guard backups like the server itself.
- **Two moderators are safer than one.** Vigil cannot reset a moderator's password or replace a lost signing key
  ([Accounts and keys](#accounts-and-keys)).

These things are manual today: there is no installer, no automatic backup, no page in the console to create
another moderator's account, and no way to change a password. The steps below use the command line for them.

## 1. Install the server

Install the tools that this page uses:

```sh
sudo apt-get update
sudo apt-get install -y curl jq openssl sqlite3 gpg git build-essential
```

### Get the program

**Build it from source for now.** The latest release, 0.2.0, is too old for this page: it forgets its keys at every
restart and has none of the options below. Install Rust from
[rustup.rs](https://rustup.rs/), then:

```sh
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

Create two secrets. The first lets you register the first moderator, the second lets you read the server's metrics:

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
  --db /var/lib/vigil-server/vigil.db \
  --bootstrap-token-file /etc/vigil-server/bootstrap-token \
  --metrics-token-file /etc/vigil-server/metrics-token
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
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
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:8080/api/v1/health/ready | jq
```

The first should say `active (running)`, the second `"status": "ok"`. A line that says `Failed to connect` before that
is normal while the server starts. If the status is not `ok`, see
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

Replace everything in `/etc/caddy/Caddyfile` with this, with your own domain:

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

Create `/etc/nginx/sites-available/vigil`, with your own domain in all five places:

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
no IPv6. Delete the two lines with `[::]`:

```sh
sudo ln -s /etc/nginx/sites-available/vigil /etc/nginx/sites-enabled/vigil
sudo nginx -t
sudo systemctl reload nginx
```

### Check it from outside

On another computer or a phone, open `https://vigil.example.org/`. The Vigil console should appear without a
certificate warning. Then run these there. The first should print `ok`, the other two `404`:

```sh
curl -fsS https://vigil.example.org/api/v1/health/ready | jq -r .status
curl -s -o /dev/null -w '%{http_code}\n' https://vigil.example.org/dns-query
curl -s -o /dev/null -w '%{http_code}\n' https://vigil.example.org/api/v1/metrics
```

## 3. Register the first moderator

A moderator, also called an ally, is the person who sets the rules and gets the alerts. They need a *signing key*,
which approves rules, and a password, which opens the console. What each one can do is in
[trust-and-keys.md](./architecture/trust-and-keys.md#who-holds-what).

**The moderator creates the signing key**, on their own device, at `https://vigil.example.org/key-setup`. They save
the key and send you only the **public key** that the page shows at the end. If they do not want to trust your server
with this, they can use [`vigilctl keygen`](./architecture/trust-and-keys.md#moderator-signing-key) instead.

**The moderator types the password.** It needs at least 15 characters and cannot be changed later, so it should come
from their password manager and you should not see it. Sit together and let them type it.

Do the rest of this section, and the next one, in one `bash` terminal on the server. It asks for the details without
showing the password, and keeps secrets out of the command history:

```bash
SERVER=https://vigil.example.org
read -r -p 'Email: ' EMAIL
read -r -p 'Name: ' NAME
read -r -p 'Public key: ' PUBLIC_KEY
read -r -s -p 'New password: ' PASSWORD; echo
export EMAIL NAME PUBLIC_KEY PASSWORD
```

Register the account. This works once, with the bootstrap token from step 1:

```bash
jq -n '{email: env.EMAIL, display_name: env.NAME, password: env.PASSWORD,
        signing_pk_b64: env.PUBLIC_KEY}' |
  curl -sS --fail-with-body "$SERVER/api/v1/mod/register" \
    -H 'Content-Type: application/json' \
    -H @<(printf 'X-Bootstrap-Token: %s\n' "$(sudo cat /etc/vigil-server/bootstrap-token)") \
    -d @- | jq
```

It prints the new account, with an ID that starts with `mod_`. The token is now worthless. Remove it, and the
option that names it:

```sh
sudo rm /etc/vigil-server/bootstrap-token
sudo sed -i '/--bootstrap-token-file/d' /etc/systemd/system/vigil-server.service
sudo systemctl daemon-reload
sudo systemctl restart vigil-server
```

The moderator can now sign in to the console.

### Sign in on the command line

The next steps need a session. This stores one in `TOKEN` for 24 hours and defines a short command, `api`, that uses
it. If you come back later in a new terminal, set `SERVER`, `EMAIL` and `PASSWORD` again as above first:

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

**Without an alert channel, nobody is told when protection stops.** Alerts only appear in the console, for whoever
happens to look. The simplest channel is [ntfy](https://ntfy.sh/), an app that shows notifications on a phone.

The console can set it up, test it and turn it off: open **How Alerts Reach You** and follow the steps. Every moderator can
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
requests and difficult check-ins. Use `WARN` for problems only. [Alerts](./architecture/server.md#alerts) lists the
other kinds of channel with their settings, and which addresses are refused.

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

To change the account later, do the same again. If the server does not start,
`sudo journalctl -u vigil-server -n 5` says what is wrong with the account. Use port 465 if your provider says so. The
companies that carry an email can read it, and an alert
[says only that something happened](./architecture/server.md#what-an-alert-says).

The user view needs a sign-in code. This prints one, which works once and for 15 minutes:

```bash
api "/api/v1/mod/users/$USER_ID/login-code" -X POST | jq -r .login_code
```

### Add a second moderator

Do this soon. The second moderator creates their own key, as above. Then ask for `EMAIL`, `NAME`, `PUBLIC_KEY` and
`PASSWORD` again with the first commands of this section, and register them with the first moderator's session:

```bash
BACKUP_ID=$(jq -n '{email: env.EMAIL, display_name: env.NAME, password: env.PASSWORD,
    signing_pk_b64: env.PUBLIC_KEY}' | api /api/v1/mod/register -d @- | jq -r .moderator.id)
unset PASSWORD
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

## 4. Back up

A backup has two parts, kept in different places:

| What | How often | Where |
| --- | --- | --- |
| The key file, `vigil.db.keys` | Once, and after `replace-lost-keys` | A password manager or a sealed envelope |
| The database, `vigil.db` | Every day | Another computer, encrypted |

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

Nobody is told when a backup fails, so look at these lines once a month.

### Keep a copy somewhere else

A copy on the same disk is lost with the disk. At least once a week, encrypt the latest one and move it to another
computer. The records in it are personal, so do not store it unencrypted. `gpg` asks for a passphrase, which belongs
in your password manager:

```bash
LATEST=$(sudo ls /var/backups/vigil-server | grep '\.db$' | tail -n 1)
sudo cat "/var/backups/vigil-server/$LATEST" |
  gpg --symmetric --cipher-algo AES256 --output "$HOME/$LATEST.gpg"
```

Copy the `.gpg` file away, for example with `scp`. To open it later, in a directory that only you can read:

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

## 5. Practise a restore

Do this once after installing, then twice a year. It does not disturb the running server. **An untested backup is a
hope, not a backup.**

You need the key file from your password manager and a backup. For the last check, you also need `vigil-server.pub`
and a checkpoint that was saved **before** the backup was made.

Put everything in a new directory. If you take the backup from another computer, name that file instead:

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

Check the log. It should print `"valid": true`:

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
  curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:8080/api/v1/health/ready | jq
  kill $!; wait
' drill "$DRILL"
```

It should print `"status": "ok"`. A copy that does not match its keys is refused instead. Delete the copy:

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

Paste the key line, press Enter, then Ctrl-D. Check the log with `verify-log` as in the drill, but with this
database, and start the server:

```sh
sudo systemctl start vigil-server
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:8080/api/v1/health/ready | jq
```

If your checkpoint is newer than the backup, `verify-log` says that `the log ends at entry …, but the checkpoint covers
… entries`. That is expected, because later entries are lost. Check with an older checkpoint as well, because any other
message means that the log was changed or damaged.

Afterwards:

- **Expect alerts.** Every device looks silent since the backup until its next heartbeat. The console shows
  [how much of that was the server](./architecture/server.md#server-downtime).
- **Tell the moderators which day you went back to.** They have to repeat what they did since: published rules,
  grants, new accounts, alert channels and new devices. A device released since then is expected again, and will be
  reported as missing.
- **Set up the [daily backup](#4-back-up) again** if this is a new computer, and the
  [mail account](#add-the-protected-person-and-an-alert-channel) if the server had one. It is in no backup, and without it
  nobody gets alerts by email.
- **Clean up.** Delete `vigil-restored.db`, and once you are sure, `/var/lib/vigil-server.before-restore`.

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

**Nobody can reset it**, the operator included.

- **If another moderator can still sign in**, they register a new account for that person, with a new email address
  and a new signing key, and [assign it as a backup](#add-a-second-moderator). If the lost account was `primary`, it
  keeps that role and cannot be removed. The devices still obey the lost account's signing key, so the moderator
  should keep that key, or set the devices up again under the new account.
- **If nobody can sign in**, there is no way back into this server. `assign-primary` refuses, because the user still
  has a moderator. Start again with a new database, and set up every device again.

### A moderator lost their signing key

The devices that trust this key obey no other, and the key
[cannot be replaced](./architecture/trust-and-keys.md#moderator-signing-key). Protection and reporting continue, but
nobody can change the rules. Look for the printed recovery sheet and the password manager entry first. If it is
really gone:

1. Register a new account with a new key, as above, and assign it to the user.
2. Release each device. Two of its other key holders
   [sign the release](./architecture/trust-and-keys.md#signing-a-release) together.
3. Set each device up again with an enrollment token from the new account, and name the new key holders.

If fewer than two of a device's key holders still have their keys, the device
[cannot be released](./architecture/trust-and-keys.md#who-can-release-a-device). It keeps its last rules and keeps
reporting.

## Upgrade

Read the release notes and [Upgrades and version support](./upgrades.md) first. The short version: one release at a
time, server first, then `vigilctl` and the devices, and never back to an older version.

1. Build or download the new version as in [step 1](#1-install-the-server), but do not install it yet. To build
   the latest code, run `git pull` before `cargo build`.
2. Make a backup, keep the old program, and swap:

   ```sh
   sudo systemctl stop vigil-server
   sudo systemctl start vigil-backup
   sudo cp -p /usr/local/bin/vigil-server /usr/local/bin/vigil-server.old
   sudo install -m 0755 target/release/vigil-server target/release/vigilctl /usr/local/bin/
   sudo systemctl start vigil-server
   curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:8080/api/v1/health/ready | jq
   ```

3. Sign in to the console and check that devices report again.

If the new version does not start, read `sudo journalctl -u vigil-server -n 50`. A failed upgrade leaves the database
as it was, so you can put `vigil-server.old` back. If the new version did start and you still want to go back, the
old one refuses the upgraded database. You then need the backup, and lose what came after it.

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

Look at these first:

- `vigil_alert_deliveries_total` with `failed` or `dropped` above 0: moderators missed alerts.
- `vigil_devices` with `missing` or `tamper_suspected` above 0: a moderator should be dealing with it.
- `vigil_deadman_sweep_failures_total` above 0: the check for silent devices failed.

Once a month: look at the [backup](#4-back-up), at free disk space with `df -h`, and ask each moderator whether they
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
| `Address already in use` | Another program uses port 8080. `sudo ss -ltnp 'sport = :8080'` shows which. Stop it, or change `--listen` and the address in the proxy |
| `the key file … does not exist, but this database was created with server keys` | [The key file is lost](#the-servers-key-file-is-lost) |
| `the key file … does not match this database` | The key file belongs to another database. Put the right one back |
| `the key file … has mode …, so other accounts can access it` | `sudo chmod 600 /var/lib/vigil-server/vigil.db.keys` |
| `cannot read the key file …: Permission denied` | `sudo chown -R vigil-server: /var/lib/vigil-server` |
| `this database was written by a version of vigil-server that did not store its keys` | It comes from 0.2.0 or earlier. See [From 0.2.0](./upgrades.md#from-020) |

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

In order:

1. Is it switched on and online? It becomes `healthy` or `degraded` with its next heartbeat.
2. Is its clock right? The server refuses a device whose clock is
   [more than 15 minutes off](./architecture/protocol.md).
3. Is the client running? On Linux: `systemctl status vigil-daemon`.
4. `unknown` means that the device never sent a heartbeat, or did not say whether it is protected.
   `unenrolled` is final, and the device has to be set up again.
   [Device states](./architecture/server.md#device-states) explains the others.

If nothing explains it, the moderator should ask the user. A missing device is what switching Vigil off looks like,
and `missing` cannot be dismissed. The alert repeats every day until the device reports or is released.

### Devices are refused after a clock change

If **many** devices are refused at once, the server's clock is probably wrong. Check it, and switch on automatic
time:

```sh
timedatectl
sudo timedatectl set-ntp true
```

### Alerts do not arrive

The moderator [signs in on the command line](#sign-in-on-the-command-line) and lists their channels with
`api /api/v1/mod/alerts/channels | jq`:

- **`status` is `unusable`:** save the channel again, as after [lost keys](#the-servers-key-file-is-lost). If its `kind`
  is `server_email`, check that the server has its [mail account](#add-the-protected-person-and-an-alert-channel). If it
  has, ask for a new code in the console instead.
- **`enabled` is `false`, or `min_severity` is too high:** save it again with other settings.
- **All looks right:** [send a test](#add-the-protected-person-and-an-alert-channel). `sudo journalctl -u vigil-server | grep 'delivery failed'` shows failed deliveries. They are
  [not sent again](./architecture/server.md#delivery-and-failures), but the events are in the console.
- **Saving is refused:** a service on your own network has to be
  [allowed by the operator](./architecture/server.md#where-alerts-may-go) with `--allow-alert-destination`.

### Port 53 is taken

That is not the server. `vigil-server` answers DNS only over HTTPS and never opens port 53. The client on a protected
computer does, and can collide there with `systemd-resolved` or another DNS program. See the
[guide for its platform](./README.md#hardening--deployment-guides).

### Sign-in says "too many failed sign-ins"

After ten wrong passwords for one account, sign-in is blocked for up to five minutes, even with the right password.
Wait. If you did not cause it, somebody is guessing. That does not
[affect sessions or alerts](./architecture/server.md#sign-in-attempts).

### The disk is full

`df -h` shows it. The server keeps its records for good, except for [usage](./architecture/server.md#usage). Move old
backups to another computer or give the server more space. Do not delete anything in `/var/lib/vigil-server`.

### Something looks like a security problem

Do not open a public issue. [`SECURITY.md`](../SECURITY.md) says how to report it privately.

## What has been tested

The author ran the commands on this page in December 2026, on a clean Ubuntu 24.04 system with `systemd`, against a
build from source. Both proxy files were checked with the real programs, Caddy 2.6.2 and nginx 1.24, and passed
requests to the server. The backup was taken while the server ran, restored into a fresh directory and checked with
`verify-log`.

**Not tested:**

- Anything that needs the internet: a real certificate from Let's Encrypt, `certbot`, a check from another network, and
  delivery to `ntfy.sh`. Local stand-ins took their place.
- Installing Rust with `rustup`, and downloading a release that this page can use, because there is none yet.
- nginx over IPv6, and `timedatectl set-ntp`.
- Setting up real devices again after a restore or lost keys. Automated tests
  [restore a backup with a device enrolled](./architecture/server.md#backup-and-restore).
- **The whole page by another person.** That is still open.

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
