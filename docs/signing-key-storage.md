# Keeping the Signing Key in a Password Manager

`vigilctl` can read the moderator signing key from any program that prints it, and can hand a new key to any
program that reads it from standard input. The key then never has to be in a plain file. What the key is, and its
text form, are in [trust-and-keys.md](./architecture/trust-and-keys.md#moderator-signing-key).

## How it works

`sign-policy`, `sign-grant`, `sign-release`, `sign-key-holders`, `cosign` and `prove-key` take either `--key <file>` or
`--key-cmd "<command>"`:

```sh
vigilctl sign-policy --policy policy.toml --key-cmd 'pass show vigil/signing-key' --out policy.signed.json
```

- **The command runs in a shell**, so pipes and quotes work: `/bin/sh -c` on Linux and macOS, `cmd.exe /D /S /C`
  on Windows. It runs with your rights, so use only commands you trust.
- **It can ask you things.** Its standard input and its error messages stay on your terminal.
- **What it prints is never shown**, also when it is not a key. `vigilctl` reads at most 16 KiB, keeps it in memory
  that it clears afterwards, and says what is wrong without repeating it.
- **It has to print the key and nothing else**, as one line or as the JSON of a key file. If it fails, prints
  nothing or prints something else, nothing is signed.

`keygen --store "<command>"` creates a key and gives it to a command as one line on standard input:

```sh
vigilctl keygen --store "$store" --key-cmd "$load" --pub-out moderator.pub
```

1. It runs `--key-cmd` first and stops if that prints anything, because the entry then exists.
2. It runs `--store` and discards what that command prints, because some managers repeat what they saved.
3. It runs `--key-cmd` again. Only if that returns the same key does it report success and write the public key.

`vigilctl` does not write the key to disk and does not put it on a command line or in the environment. The command
that you give has to be as careful: **pass the key on through standard input only**. A key on a command line can be
read by other programs and ends up in your shell history, so `vigilctl` refuses a command that contains one.

**The store command has to refuse to replace an entry.** `vigilctl` cannot tell a missing entry from one that it
could not read, for example because the manager was locked. The commands below all refuse, or add a second entry. A
replaced key is gone, and the devices that pinned it have to be enrolled again.

Put `vigilctl key-text --key <file>` in front of a store command to move an existing key, for example
`vigilctl key-text --key moderator.key.json | sh -c "$store"`. Read it back with
`vigilctl sign-policy --key-cmd "$load"` and check the result with `verify-policy` before you delete the file.

**Check now and then that you can still read the key.** The console asks for a
[check-up](./architecture/trust-and-keys.md#key-check-ups) every 90 days, which `vigilctl prove-key --key-cmd "$load"`
answers.

## Recipes

Set `store` and `load` as shown, then use the two commands above.

| Manager | Run by us |
| --- | --- |
| `pass` | Yes, version 1.7.4 on Linux |
| Linux keyring | Yes, `secret-tool` with GNOME Keyring |
| macOS Keychain | Yes, on macOS 26.6, in a keychain made for the test. CI repeats it on macOS 15 |
| 1Password | **No.** Follows the command reference on developer.1password.com |
| Bitwarden | **Only up to `bw encode`**, version 2026.11.2. Saving and reading were checked against the source |
| Windows | **Not on Windows.** The scripts ran in PowerShell 7.4 on Linux, where Windows encryption does not exist |

Try a recipe that we did not run with a throwaway key first.

### `pass`

```sh
load='pass show vigil/signing-key'
store='test ! -e "${PASSWORD_STORE_DIR:-$HOME/.password-store}/vigil/signing-key.gpg" &&
  pass insert --multiline vigil/signing-key'
```

The `test` is needed: `pass insert` replaces an entry without asking when its input is not a terminal. The entry
may hold nothing but the key.

### Linux keyring

`secret-tool` comes with libsecret and works with GNOME Keyring and other Secret Service keyrings.

```sh
load='secret-tool lookup service vigil account signing-key'
store='secret-tool search --all service vigil account signing-key 2>&1 | grep -q . && exit 1
  secret-tool store --label="Vigil signing key" service vigil account signing-key'
```

The search is needed, because `secret-tool store` replaces an entry with the same attributes. It also finds an entry
in a locked keyring. While the keyring is unlocked, any program that you run can read the key.

### macOS Keychain

```sh
load='security find-generic-password -a vigil -s vigil-signing-key -w'
store='sed "s/^/add-generic-password -a vigil -s vigil-signing-key -w /" | security -i'
```

`security add-generic-password` takes the password as an argument or asks for it on the terminal. With `-i` it reads
whole commands from standard input, so the key stays off the command line. Without `-U` it refuses to replace an
item. macOS lets the program that created an item read it without asking, and here that program is `security`. While
the keychain is unlocked, any program that you run can therefore read the key.

### 1Password

```sh
load='op document get "Vigil signing key"'
store='op document create - --title "Vigil signing key" --file-name vigil-signing-key.txt'
```

This saves the key as a document, because `op` reads a document from standard input as it is. Creating a second
document with the same title does not replace the first. Add `--vault <name>` to both commands to choose a vault.

A key that you saved as a password, for example from the [key setup page](./architecture/server.md#key-setup-page),
is read with `op read "op://<vault>/<item>/password"`.

### Bitwarden

Needs [`jq`](https://jqlang.org). Run `bw unlock` first and set `BW_SESSION` as it says, or `bw` asks for your master
password each time.

```sh
load='bw get notes "Vigil signing key"'
store='jq -Rc "{type: 2, name: \"Vigil signing key\", notes: ., secureNote: {type: 0}}" |
  bw encode | bw create item'
```

This creates a secure note. A second note with the same name does not replace the first, but `bw get` then reports
that it found more than one. A key saved as the password of a login is read with `bw get password "<name>"`.

### Windows

There is no recipe for Credential Manager. Its command, `cmdkey`, takes the password as an argument or asks for it,
and never prints it again. These two PowerShell scripts keep the key in a file that Windows encrypts for your
account (DPAPI). Save them in a folder that only you can change.

`store-key.ps1`:

```powershell
$file = Join-Path $env:APPDATA 'vigil-signing-key.txt'
if (Test-Path $file) { exit 1 }
[Console]::In.ReadLine() | ConvertTo-SecureString -AsPlainText -Force |
  ConvertFrom-SecureString | Set-Content $file
```

`load-key.ps1`:

```powershell
$file = Join-Path $env:APPDATA 'vigil-signing-key.txt'
if (-not (Test-Path $file)) { exit 1 }
$key = Get-Content $file | ConvertTo-SecureString
[System.Net.NetworkCredential]::new('', $key).Password
```

In that folder:

```powershell
$store = 'powershell -NoProfile -ExecutionPolicy RemoteSigned -File store-key.ps1'
$load = 'powershell -NoProfile -ExecutionPolicy RemoteSigned -File load-key.ps1'
vigilctl keygen --store $store --key-cmd $load --pub-out moderator.pub
```

The file can only be opened by your account on that computer. Keep another copy of the key, for example on a printed
sheet, or a reset of Windows loses it.

## Key files

`keygen --out <file>` still works, and so does `--key <file>`.

- **On Linux and macOS** the file can be read only by you from the moment it exists. If it replaces a file that
  others could read, `vigilctl` creates a new file and moves it into place. When `--key` names a file whose
  permissions let other users read it, `vigilctl` prints a warning and carries on.
- **On Windows** the file gets the permissions of its folder. `vigilctl` does not check them and prints no warning.
  Use a folder inside your user profile, not a shared one.
