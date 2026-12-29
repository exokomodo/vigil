# Developer Onboarding

This guide gets the server, the CLI and the Linux daemon running on your machine. Every command in an
`sh` block was run on Ubuntu 24.04 as root. Steps that could not be run there are listed at the
end.

Run all commands from the repository root.

## Prerequisites

- Rust through `rustup`. `rust-toolchain.toml` selects the stable toolchain with `clippy` and `rustfmt`.
- `curl` and `jq` for the examples.
- Node.js 22 (see `.nvmrc`) for the TypeScript build and checks, the browser extension tests and the DNS
  check.
- For the daemon only: Linux, root, `nftables`, `iproute2` and `unshare`.

## 1. Build and check

The first build takes about two minutes.

```sh
cargo build --workspace
./target/debug/vigilctl version
```

These are the checks to run before a pull request:

```sh
make check
make test
```

`make check` runs the format check, `clippy` with warnings denied, both TypeScript type checks and the
spelling and Markdown checks, and compiles the Swift package on macOS. `make test` includes the browser extension tests. `make build` builds
in release mode unless you pass `PROFILE=debug`.

## 2. Start the server

Development files go in `target/dev`, which git ignores.

```sh
mkdir -p target/dev
export VIGIL=http://127.0.0.1:8080
./target/debug/vigil-server --db target/dev/vigil.db --fetch-lists false > target/dev/server.log 2>&1 &
SERVER_PID=$!
sleep 1
curl -fsS $VIGIL/api/v1/health
```

The console is at <http://127.0.0.1:8080/>.

The first start also creates the server's
[keys](./architecture/trust-and-keys.md#server-key-and-master-key) in `target/dev/vigil.db.keys`. Later starts
need that file. To begin again, delete both files.

## 3. Create a moderator, a user and a policy

Create the operator account of the server with the
[bootstrap token](./architecture/trust-and-keys.md#setting-up-a-new-server), which the server printed to its log
when it started, and sign in with it:

```sh
BOOTSTRAP=$(grep -A 2 'this bootstrap token:' target/dev/server.log | tail -n 1 | tr -d ' ')
curl -fsS $VIGIL/api/v1/operator/register -H 'Content-Type: application/json' \
  -H "X-Bootstrap-Token: $BOOTSTRAP" -d '{"name":"operator","password":"dev-only-password"}'
OPERATOR_TOKEN=$(curl -fsS $VIGIL/api/v1/operator/login -H 'Content-Type: application/json' \
  -d '{"name":"operator","password":"dev-only-password"}' | jq -r .token)
```

A moderator needs an [invitation](./architecture/server.md#inviting-a-moderator) from the operator. Make one, create a
signing key, and accept the invitation with its public half:

```sh
invite() {
  curl -fsS $VIGIL/api/v1/operator/invitations -H "Authorization: Bearer $OPERATOR_TOKEN" \
    -H 'Content-Type: application/json' -d '{}' | jq -r .secret
}
./target/debug/vigilctl keygen --out target/dev/moderator.key.json --pub-out target/dev/moderator.pub
curl -fsS $VIGIL/api/v1/invitations/accept -H 'Content-Type: application/json' \
  -d "{\"secret\":\"$(invite)\",\"email\":\"mod@example.test\",\"display_name\":\"Dev Moderator\",
       \"password\":\"dev-only-password\",\"signing_pk_b64\":\"$(cat target/dev/moderator.pub)\"}"
```

Sign in and create a user:

```sh
TOKEN=$(curl -fsS $VIGIL/api/v1/mod/login -H 'Content-Type: application/json' \
  -d '{"email":"mod@example.test","password":"dev-only-password"}' | jq -r .token)
USER_ID=$(curl -fsS $VIGIL/api/v1/mod/users -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"display_name":"Dev User"}' | jq -r .id)
echo "$USER_ID"
```

Releasing a device takes two people, so add a second moderator with a key of their own:

```sh
./target/debug/vigilctl keygen --out target/dev/second.key.json --pub-out target/dev/second.pub
SECOND_ID=$(curl -fsS $VIGIL/api/v1/invitations/accept -H 'Content-Type: application/json' \
  -d "{\"secret\":\"$(invite)\",\"email\":\"second@example.test\",\"display_name\":\"Second Moderator\",
       \"password\":\"dev-only-password\",\"signing_pk_b64\":\"$(cat target/dev/second.pub)\"}" \
  | jq -r .moderator_id)
curl -fsS $VIGIL/api/v1/mod/assignments -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"moderator_id\":\"$SECOND_ID\",\"user_id\":\"$USER_ID\",\"role\":\"quorum_cosigner\"}" | jq .
SECOND_TOKEN=$(curl -fsS $VIGIL/api/v1/mod/login -H 'Content-Type: application/json' \
  -d '{"email":"second@example.test","password":"dev-only-password"}' | jq -r .token)
```

Create, sign, verify and publish a policy:

```sh
./target/debug/vigilctl init-policy --profile standard --user-id "$USER_ID" \
  --out target/dev/policy.toml
./target/debug/vigilctl sign-policy --policy target/dev/policy.toml \
  --key target/dev/moderator.key.json --out target/dev/policy.signed.json
./target/debug/vigilctl verify-policy --envelope target/dev/policy.signed.json \
  --pubkey target/dev/moderator.pub
curl -fsS $VIGIL/api/v1/mod/policies -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d @target/dev/policy.signed.json | jq '.policy | {id, version}'
```

You can sign in to the console with the same email and password. To see the user's view, create a
sign-in code, which lasts 15 minutes and works once:

```sh
curl -fsS -X POST $VIGIL/api/v1/mod/users/$USER_ID/login-code \
  -H "Authorization: Bearer $TOKEN" | jq -r .login_code
```

The token works for 24 hours. When you are done with it, `POST /api/v1/mod/logout` with the same header ends the
session. To change how many queries `/dns-query` answers, start the server with `--dns-queries-per-minute`.

For a server that already holds seeded data, run `make demo`. See [demo.md](./demo.md).

## 4. Inspect the daemon without root

These commands only print output:

```sh
./target/debug/vigil-daemon render-nft --policy target/dev/policy.toml
./target/debug/vigil-daemon print-templates --kind systemd
```

## 5. Run the daemon

`make test/e2e/linux` checks most of what this section shows, by itself. To look around by hand, go on.

`vigil-daemon run` applies firewall rules that block direct DNS for every user except `_vigil`. Use a
separate network namespace so your machine's own network is not affected.

Stop the server from step 2 and remove its files:

```sh
kill "$SERVER_PID"
rm -rf target/dev
```

Open a root shell in a new network namespace:

```sh
unshare --net bash
```

In that shell, bring up loopback and create the service account that the firewall rules name. This
account is created on your real system.

```sh
ip link set lo up
useradd --system --no-create-home --shell /usr/sbin/nologin _vigil
```

**Repeat steps 2 and 3 in this shell**, because the namespace cannot reach a server outside it. Then
create an enrollment token and start the daemon:

```sh
ENROLL=$(curl -fsS $VIGIL/api/v1/mod/enrollment-tokens -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "{\"user_id\":\"$USER_ID\"}" | jq -r .enrollment_token)
./target/debug/vigil-daemon run --server-url $VIGIL --enrollment-token "$ENROLL" \
  --moderator-pk "$(cat target/dev/moderator.pub)" \
  --release-holders "$(cat target/dev/second.pub)" --heartbeat-secs 10 \
  --state-dir target/dev/state \
  > target/dev/daemon.log 2>&1 &
sleep 12
cat target/dev/daemon.log
nft list table inet vigil
```

The log shows `heartbeat acknowledged` with a rising `seq`. Check the device on the server:

```sh
curl -fsS $VIGIL/api/v1/mod/devices -H "Authorization: Bearer $TOKEN" \
  | jq '.[] | {id, deadman_state, last_heartbeat_seq}'
```

Query the DNS proxy, which listens on port 5353 by default:

```sh
node -e '
const r = new (require("dns").Resolver)();
r.setServers(["127.0.0.1:5353"]);
for (const n of ["dns.google", "www.google.com"])
  r.resolveCname(n, (e, a) => console.log(n, e ? e.code : a));'
```

`dns.google` is blocked and gives `ENOTFOUND`. `www.google.com` gives `forcesafesearch.google.com`. Names
that need the upstream resolver time out, because the namespace has no outside network.

Release the device. Both moderators sign the same message, one after the other:

```sh
DEVICE_ID=$(curl -fsS $VIGIL/api/v1/mod/devices -H "Authorization: Bearer $TOKEN" | jq -r '.[0].id')
./target/debug/vigilctl sign-release --device-id "$DEVICE_ID" --holders-version 1 \
  --reason "dev teardown" --key target/dev/moderator.key.json --out target/dev/release.json
REQUEST_ID=$(jq '{envelope: .}' target/dev/release.json \
  | curl -fsS $VIGIL/api/v1/mod/devices/$DEVICE_ID/unenroll-quorum -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' -d @- | jq -r .quorum.id)
./target/debug/vigilctl cosign --envelope target/dev/release.json \
  --key target/dev/second.key.json --out target/dev/release.both.json
jq '{envelope: .}' target/dev/release.both.json \
  | curl -fsS $VIGIL/api/v1/mod/quorum/$REQUEST_ID/approve -H "Authorization: Bearer $SECOND_TOKEN" \
    -H 'Content-Type: application/json' -d @- | jq .quorum.status
sleep 12
tail -n 1 target/dev/daemon.log
```

The daemon removes its firewall table, logs `clean unenrollment verified` and exits. Clean up and leave
the namespace:

```sh
kill "$SERVER_PID"
userdel _vigil
exit
```

### What to expect

- A heartbeat logs `tamper=true` and stores a `FIREWALL_RULE_TAMPER` event only after something changed the
  `inet vigil` table. Try `nft delete table inet vigil`: the next heartbeat reports it and restores the table.
- After a restart the daemon continues as the same device, and `--enrollment-token` is not needed. The next
  heartbeat carries a `DAEMON_KILLED_RESTARTED` event. To enroll a new device, remove the state directory.
- If the server cannot be reached, the daemon logs `heartbeat failed` and tries again after 5 seconds or more.
  Restarting the server does no harm, as long as it finds its [keys](#2-start-the-server).

## 6. Change the console

`vigil-server` embeds `web/dist/` when it is compiled. After editing `web/src/app.ts`, rebuild both:

```sh
make build/web
cargo build -p vigil-server
```

Commit the regenerated `web/dist/app.js` with the source change. `index.html` and `styles.css` in
`web/dist/` are edited by hand.

## Not verified here

- Running the daemon as a systemd service. A test parses the bundled unit's command line.
- Resolving names through a real upstream resolver, or pointing the system resolver at the proxy.
- macOS, Windows, Android and iOS builds. See [platforms.md](./architecture/platforms.md#what-ci-covers).
- Using the browser extension in a browser. It builds, its tests run and Chrome can package it.
- Sending real alerts by email, ntfy, Matrix or Signal.
