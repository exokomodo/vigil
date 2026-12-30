# The First Thirty Days: a Checklist

This page is for two people who want to try Vigil for thirty days on a real Linux computer. You need not have read
anything else first. It says what to agree on, what to set up, what to try each week and what should happen.

- **The user** is the person whose computer is filtered.
- **The ally** signs the rules, is told when protection stops, and approves requests. The console and the other pages
  also say *moderator*.
- **The operator** keeps the server running. The ally can be the operator. **The user must not be**: whoever runs the
  server can stop the alerts.

**Nobody has done this yet.** Most single steps were tried by a program in virtual machines and containers, not by people on
real computers over days.
[Steps nobody has tried](#steps-nobody-has-tried) lists what is new. Do not begin on a computer that somebody needs for
work the next morning.

Read sections 1 and 2 together **before you install anything**.

## 1. The way back

With Vigil, the computer asks a program of Vigil for the address of every website. If that program stops or
fails, **no website opens at all**. This section gets the computer online again.

Print it, or save it on a phone. You cannot open this page on a computer without internet.

**The user cannot do this alone.** It needs the administrator password, which the ally holds. Agree now how the ally
helps on a bad day: in person, or by reading the password out over the phone and changing it afterwards.

### First, look

Press Ctrl+Alt+F3 for a text screen, and sign in with the administrator account. Ctrl+Alt+F1 or F2 goes back to the
desktop. If you signed in as `root`, leave out `sudo` below.

```sh
sudo systemctl status vigil-daemon
sudo journalctl -u vigil-daemon -n 50
```

Often a restart is enough:

```sh
sudo systemctl restart vigil-daemon
```

If only some sites fail, the filter works and the rules block them. If all sites fail right after new rules arrived,
the list of sites may still be missing. Wait a minute, then read the second command's output again.

### Then, take Vigil out of the way

Do the steps in this order. If you remove the firewall rules first, Vigil puts them back.

1. Stop Vigil, and keep it from starting with the computer:

   ```sh
   sudo systemctl disable --now vigil-daemon.service
   ```

2. Remove its firewall rules. They stay when Vigil stops. "No such file or directory" means that they are gone already:

   ```sh
   sudo nft delete table inet vigil
   ```

3. Unlock the file that says whom to ask for addresses, and put the earlier one back:

   ```sh
   sudo chattr -i /etc/resolv.conf
   sudo ls -l /etc/vigil/resolv.conf.before
   sudo cp -P --remove-destination /etc/vigil/resolv.conf.before /etc/resolv.conf
   ```

   If the second command finds no file, write a new one instead of the third. `9.9.9.9` is a public service. Your
   router's address works too:

   ```sh
   echo "nameserver 9.9.9.9" | sudo tee /etc/resolv.conf
   ```

   If you set this in another place during the setup, such as NetworkManager, `systemd-resolved` or
   `/etc/network/interfaces`, change it back there. Vigil never sets it there itself.
   [What to run after the change](linux-hardening.md#7-after-a-release) depends on the program.

4. Open a website. If it still fails, restart the computer and try once more. If it fails then too, the cause is
   probably not Vigil.

**This is a break, not the end.** Vigil keeps its files, and the ally gets an alert that the computer is missing, once a
day until it reports again. That is intended. Do not delete anything in `/var/lib/vigil`: it is how the server knows this
computer.

**To go on after the repair**, as administrator:

```sh
sudo systemctl enable --now vigil-daemon.service
sudo rm /etc/resolv.conf
printf "nameserver 127.0.0.1\noptions edns0\n" | sudo tee /etc/resolv.conf
sudo chattr +i /etc/resolv.conf
```

The console should show the computer as reporting again within 15 minutes, with the silent time under **Silent Periods**.

**Practise this once on the first day**, while you sit together: out, open a website, and in again.

## 2. Who holds what

Fill this in before you start. Nobody can reset the things marked with a star.

| What | Who holds it | Why it matters |
| --- | --- | --- |
| Administrator password of the user's computer | The ally, and a copy in a sealed envelope with somebody you can both reach | Without it nobody can do section 1 |
| Password for the disk, if it is encrypted, and for the computer's own settings (BIOS) | The user knows the first one. The ally keeps the second | The computer does not start without the first |
| Ally's signing key ★ | The ally only, in a password manager or on paper, in two places | It signs rules, approvals and releases. A lost key cannot be replaced yet ([#71](https://github.com/exokomodo/vigil/issues/71)) |
| Ally's password for the console | The ally's password manager | It opens the console. The ally can change it there, and [set a new one with the signing key](./self-hosting.md#a-moderator-forgot-their-password) if it is lost |
| The three public keys, one for each signing key | Each owner saves their own. The ally has all three at hand for the setup | The page that makes a key shows the public key at the end. The setup of the computer asks you to compare all three |
| Two more signing keys ★ | Two other people you trust, each with an account on the server | See below |
| Password of the operator account | The operator's password manager, never the user | It invites allies and turns off their sign-in. It shows nobody's record. A command on the server replaces a lost one |
| Administrator password of the server | The operator, never the user | Whoever has it can stop the alerts and read most records |
| The server's key file and the password of the backups | The operator, in a password manager, not beside the backups | A backup is of little use without them |

**Three key holders, not one.** It takes two signatures to release a computer for good. The computer learns whose keys
count when it is set up. With only one key holder you cannot release it, and adding another later takes at least 14 days.
With three, one lost key does no harm. The other two only have to be reachable at the end.

### So that nobody locks themselves out

Do these in this order on the user's computer:

- [ ] Make a backup of the user's own files.
- [ ] Give the computer an administrator that is not the user's own account: a password for `root` (`sudo passwd root`). The
      ally types the password. A second account with `sudo` works too, but Vigil cannot tell it from the user's own. The
      console then shows the level "Standard" and a warning for as long as that account has the right.
- [ ] **Sign in with it on the text screen** (Ctrl+Alt+F3) and run `sudo true`, or sign in as `root`. Do not go on
      before this works.
- [ ] Put the copy in the envelope, and check that it is the right one.
- [ ] Only now take the administrator rights away from the user's account.
- [ ] Restart, and check that both accounts can still sign in.

From now on `sudo` does not work in the user's account. For every command with `sudo` on this page and in the Linux guide,
the ally signs in with the administrator account first. If that is `root`, run `su -` in a terminal, type its password,
and leave out `sudo`.

### Agree on this, in writing

- [ ] **The user can end the trial at any time, without giving a reason.** The ally and a second key holder then sign the
      release the same day. The user cannot leave alone yet
      ([#29](https://github.com/exokomodo/vigil/issues/29)), so this promise has to come from people.
- [ ] What gets blocked, and which app may be closed in the test.
- [ ] What the ally does after an alert: ask first, and assume nothing. Many alerts in a trial are the software's fault.
- [ ] When you talk each week, for example on Sunday evening.
- [ ] Who can read what. The operator can read most of what the server stores.
      [Private data](./architecture/private-data.md) has the list.

## 3. What you need

- **The user's computer**, with Debian 13, Ubuntu 24.04, Fedora or Arch Linux. Other systems are not ready:
  [section 8](#8-what-does-not-work-yet).
- **A computer that stays on** for the server, a domain name, and the ports 80 and 443 open to it.
- **The ally's own computer**, with `vigilctl`, the program that signs. A phone for the alerts.
- **A build of the current `main` branch.** There is no release to use yet. **Do not use 0.2.0.** Build the packages with
  `make build/deb/server` and `make build/deb`, or the ones for your system, from the same commit. Write the commit down:

  ```sh
  git rev-parse HEAD
  ```

  **These packages are called 0.2.0 as well**, because the number changes only with a release. So do not go by the file name.
  Build them on a system that is no newer than the computers that they are for, or they refuse to install.
- **`vigilctl` for the ally and for the server.** The same build leaves it at `target/release/vigilctl`. Copy that one file to both,
  and make it a command with `sudo install -m 0755 vigilctl /usr/local/bin/`. The server's package does not have it. Do not install
  the package for the user's computer on the ally's: it also changes the settings of the browsers there.

- **An afternoon together** for the setup, and about half an hour each week.

## 4. Set it up, in this order

The two guides have the commands. Tick a line only when you saw the last column yourself.

| | Step | Guide | How you know that it worked |
| --- | --- | --- | --- |
| ☐ | Install the server and save its keys | [Install](./self-hosting.md#1-install-the-server) | The key file is in the password manager |
| ☐ | Domain and certificate | [HTTPS](./self-hosting.md#2-put-https-in-front) | A phone on mobile data opens the console, without a warning |
| ☐ | The lists of sites. The server fetches them by itself, once a week | [Lists](./self-hosting.md#lists-that-the-server-fetches) | A few minutes after the start, the page `/lists` of the server shows a list with today's date |
| ☐ | The account that looks after the server. It belongs to the operator, and never to the user | [Operator account](./self-hosting.md#create-an-operator-account) | You see how the server is doing at `/operator`, and the password is saved |
| ☐ | The ally's account and key, with an invitation from the operator. If one person is both, they have two accounts | [First moderator](./self-hosting.md#invite-the-first-moderator) | The ally signs out and in again with the saved password |
| ☐ | The user, and how alerts reach the ally | [Person and alerts](./self-hosting.md#add-the-protected-person-and-an-alert-channel) | A test alert appears on the ally's phone. Choose **Everything** there (`INFO` on the command line), or requests do not arrive |
| ☐ | The two other key holders | [Second moderator](./self-hosting.md#add-a-second-moderator) | Both can sign in, and have a role for the user |
| ☐ | The first rules, with the test site below. Use the steps with `vigilctl`: the page in the console cannot add a single site | [First rules](./self-hosting.md#4-publish-the-first-rules) | The console shows them in plain words |
| ☐ | Backups | [Back up](./self-hosting.md#5-back-up) | There is a file, a copy on another computer, and a [log checkpoint](./self-hosting.md#save-a-log-checkpoint) |
| ☐ | Section 2 of this page: passwords and rights | [Accounts](./linux-hardening.md#1-threat-posture--account-separation-mandatory-for-tier-2) | The user's account can no longer use `sudo` |
| ☐ | Vigil on the user's computer. Install the package first: [open it with a double click](./linux-hardening.md#by-opening-the-package), and the desktop asks for the administrator's password. If it does not open the file, the guide has the commands. Then make the file `setup.vigil` in the console, because it is good for 30 minutes only, and open it on the computer. If no window opens, or it says "Not authorized", run `sudo vigil-daemon set-up setup.vigil`. **Compare the three keys that it shows** with the copies that their owners saved | [Set up with the file](./linux-hardening.md#set-up-with-the-file-from-the-console) | The command says "This computer joined, and its lookups go through Vigil". **Is Protection Working?** in the console says yes. Ordinary sites open, and the test site does not |
| ☐ | Practise the way back | [Section 1](#1-the-way-back) | You were out, and in again |

The browser extension is optional. It filters searches and single pages, and is [installed by hand](./linux-hardening.md#exceptions-in-the-browser-extension). Leave it out in the
first week, so that you know which part causes a problem.

**The test site.** Never test with a site that is really a problem for the user. `example.net` exists for tests and
holds nothing. In the file with the rules, put it into `deny` under `domains`, as `"*.example.net"`.

**Nights.** With the profile `standard` the ally gets an alert after 4 hours of silence. **A computer that is off or asleep
all night therefore causes an alert every night.** Vigil cannot tell a night from somebody switching it off. Decide
together:

- leave the computer on at night, or
- sign a longer time. Set `heartbeat_grace_sec` in the rules to `43200`, which is 12 hours. The ally then also hears
  12 hours later when something is really wrong.

## 5. What to try each week

Write down what happened each time, also when it went well. "Up to 15 minutes" is the time between two reports of the
computer.

### Week 1: does it hold still?

| | Try this | This should happen |
| --- | --- | --- |
| ☐ | The user opens `https://example.net` | The browser says that it cannot find the site. Other sites open as before |
| ☐ | The user works as usual for some days: mail, video calls, printer, games | Nothing breaks. If something does, write it down. This is the most useful part of the trial |
| ☐ | The user opens and closes Firefox some times | The browser opens as usual, and the ally hears nothing about it. If the ally sees "Encrypted DNS bypass blocked" for `cloudflare-dns.com` each time, also as an alert, the computer still has an older policy file for Firefox, or one that somebody changed. **Firefox then looks that name up by itself**, so the user did nothing wrong. [How to bring the file up to date](./linux-hardening.md#managed-browser-policies) |
| ☐ | Restart the computer | Sites open again without any help. The ally may see an event that Vigil was restarted |
| ☐ | Try the [checks for the user](./linux-hardening.md#6-adversarial-verification-checklist-run-as-protected-user), except those about a release or for the ally. They need the programs `dig` and `kdig`, in the packages `dnsutils` and `knot-dnsutils` on Debian and Ubuntu | Each does what the table there says. The ally sees some of them as events |
| ☐ | The ally looks at the console once | **Is Protection Working?** says yes, and **Enrolled Devices** shows the level "Hardened". "Standard" means that an account other than `root` can still become administrator, or that Vigil could not tell |

### Week 2: asking and answering

| | Try this | This should happen |
| --- | --- | --- |
| ☐ | **Approval.** The ally makes a code under **Create Sign-In Code**. The user signs in with it within 15 minutes and asks for `example.net` for 15 minutes under **Ask for Access** | The ally's phone shows that there is a request, not what for |
| ☐ | The ally opens the request, runs the command that is shown, and pastes the answer | The site opens for the user after up to 15 minutes. The user's page says whether the computer has the approval |
| ☐ | Wait until the time is over | The site is blocked again, a minute or so later. A page that is still open may stay |
| ☐ | The user asks again and the ally says no | The user sees the answer. The site stays blocked |
| ☐ | **Pause.** The ally pauses the filter for 15 minutes, as below | `example.net` opens. The computer goes on reporting. Afterwards the site is blocked again |

**The signing key.** The commands that the console shows for an answer need `vigilctl`, and the key as a text file
in place of `PATH-TO-YOUR-KEY-FILE`. If it is only in a password manager or on paper,
[this page](./signing-key-storage.md) says how to use it from there. An ally who is out with only a phone can read a request and say
no, but cannot say yes to it. A pause and a release can be signed without `vigilctl`, on a page of the console.

**The pause.** In the console, under **Pause a Device**, the ally chooses the computer and 15 minutes, and presses **Sign This
Pause**. On the page that opens they write a reason, enter their signing key and save the file. Back in the console they
choose that file and press **Give This Pause**. The page cannot send the key, but **the server delivers the page**, so whoever
runs the server could change it to keep the key. An ally who does not trust them opens **Or sign with vigilctl on your own
computer** instead, and uses the command there.

The 15 minutes run from the moment of signing, and the computer may take that long to hear of it. If you see nothing,
choose 30 minutes.

### Week 3: an app, a day off and new rules

| | Try this | This should happen |
| --- | --- | --- |
| ☐ | **New rules.** The ally [renews the rules](./self-hosting.md#change-or-renew-the-rules), and adds `"*.example.org"` and an app to close, as below | The console says what gets stricter. After up to 15 minutes the computer shows the new version, and `example.org` is blocked |
| ☐ | **An app that closes.** The user opens that app, with nothing unsaved in it | It closes within about half a minute. If you set up notices, a message says so. The ally sees "Denied app was open" under **Recent Telemetry & Tamper Events**, once a day for each app. The user finds the list of such apps under **Apps That Vigil Closes** |
| ☐ | Let the app run while the ally publishes rules that name it | With notices set up: a message, then it closes after a minute. Without: it stays open until it is closed and opened again |
| ☐ | **A day off.** Switch the computer off for 24 hours | The ally gets an alert that the computer is missing, after 4 hours or the time you chose, and again each day |
| ☐ | Switch it on again | It reports by itself. **Silent Periods** keeps the time, with a likely cause |

**The app.** Choose a harmless one, such as the calculator. While it is open, run `ps -e` in a terminal and look for it in the
last column. **Vigil needs the name of the program**, which is not always the name in the menu: the calculator of KDE is `kcalc`,
and the one of GNOME is `gnome-calculator`. `ps -e` cuts a name off after 15 characters. Vigil understands the whole name and the one
that is cut. Then close the app. The ally adds the name to the rules from before they were signed:

```sh
vigilctl block --app gnome-calculator --policy rules-next.json --out rules-edit.json
```

Then they add `"*.example.org"` to `deny` in the new file, and go on with step 2 of
[renewing](./self-hosting.md#change-or-renew-the-rules), with `rules-edit.json` in place of `rules-next.json`.

On most modern desktops (Wayland), first set up
[screen time in the session](./linux-hardening.md#screen-time-in-a-wayland-session), or Vigil does not know which app is
open. [Notices](./linux-hardening.md#notices-before-an-app-closes) are a second step. **Closing an app can lose unsaved
work.** Vigil does not save anything first.

### Week 4: care, and the end

| | Try this | This should happen |
| --- | --- | --- |
| ☐ | **Update.** Make a backup. Build the newest `main`, and update [in this order](./upgrades.md#upgrade-order): server, `vigilctl`, the user's computer | The computer goes on as the same one, with the same rules. The ally gets an alert that Vigil was restarted |
| ☐ | **Restore.** [Practise it](./self-hosting.md#6-practise-a-restore) with the newest backup | The two checks print `"valid": true` and `"status": "ok"`. The real server is not disturbed. For the first check you need the [log checkpoint](./self-hosting.md#save-a-log-checkpoint) from before that backup |
| ☐ | Answer the [questions at the end](#at-the-end) | |
| ☐ | **Release**, on the last day. The ally and a second key holder [sign it](./self-hosting.md#release-a-device), each in their own browser | After up to 15 minutes the console shows **Released**. `example.net` opens, and sites still open after a restart |

Two builds of `main` can have the same version number. The package manager may then say that there is nothing to do. On
Debian and Ubuntu use `sudo apt install --reinstall ./file.deb`, and on Fedora `sudo dnf reinstall ./file.rpm`.

If you want to go on after the thirty days, release the computer all the same if you can, and set it up again. The release
is the step you have to rely on, so it should not be the one that nobody tried.

## 6. Write down every snag

A snag is anything that surprised you, took too long, or needed a second try. Write it down **the same day**. Both of you
keep a table:

| Day | Who | What I wanted | What happened | Minutes lost | Solved by |
| --- | --- | --- | --- | --- | --- |
| 3 | User | Print a page | The printer was not found | 20 | Not yet |
| | | | | | |
| | | | | | |

Each week, go through it together. Whatever is Vigil's fault becomes [an issue](https://github.com/exokomodo/vigil/issues).
Two rules for that:

- **An issue is public. Name no person, site or app**, and paste no logs or pictures that show one.
- **If you found a way around the filter, do not write an issue.** Tell us [privately](../SECURITY.md).

## 7. Stop at any time

- **For a moment:** ask for a pause, as in week 2.
- **For good:** the ally and a second key holder [release the computer](./self-hosting.md#release-a-device). That puts the
  settings back and keeps Vigil from starting with the computer. Then remove the package, as the
  [Linux guide](./linux-hardening.md#7-after-a-release) says.
- **If something is broken**, or the server is gone: [section 1](#1-the-way-back), as administrator. The computer works
  again, but the server goes on calling it missing until it is released.

Afterwards give the user their administrator rights back, and change the password that was in the envelope. Decide together
what happens to the server's records and backups.

## 8. What does not work yet

- **Only Linux.** On a Mac, on Windows and on an iPhone, Vigil filters nothing. The Android app has only run in an
  emulator, and there is no way to install it for daily use
  ([#576](https://github.com/exokomodo/vigil/issues/576)).
- **The user has no way out alone** ([#29](https://github.com/exokomodo/vigil/issues/29)).
- **A lost signing key cannot be replaced** ([#71](https://github.com/exokomodo/vigil/issues/71)).
- **There is no place on the computer** for the offline codes that the console can make.
- **Time limits for social media and video** count only the [common Linux apps](./architecture/platforms.md#apps-the-daemon-recognises)
  that Vigil knows, such as VLC and FreeTube, and no chat apps such as Discord
  ([#291](https://github.com/exokomodo/vigil/issues/291)). They count websites only if the browser extension is connected. Limits
  for an app that you name do work.
- **The browser extension is in no store**, and has to be installed by hand
  ([#202](https://github.com/exokomodo/vigil/issues/202)).
- **A computer that is set up a second time** gets a second entry. The old one stays in the console as missing. The ally
  can mark it as set up again ([#594](https://github.com/exokomodo/vigil/issues/594)).

The [list of features](./architecture/features.md) has everything else.

## Steps nobody has tried

These are new. Expect the first snags here, and write them down even if they work.

- **Section 1 on a computer with a real problem.** On 28 December 2026 its commands worked as written, on an Ubuntu 24.04
  virtual machine without a desktop, where nothing was broken. Practise it on the first day all the same.
- A person and a computer on a server with a real domain name and a real certificate. A first test server of that kind
  runs. So far only its health check, HTTPS, the backup and the download of the lists were looked at.
- The setup on a computer that somebody uses. It was tried in containers and in virtual machines, on 28 December 2026 also with
  the window that opens the file, on GNOME 48 on Debian 13.
- Installing the package with a double click on a computer that somebody uses. On 30 December 2026 it worked in virtual
  machines with [three desktops](./linux-hardening.md#by-opening-the-package).
- Alerts through the real ntfy service, and through a mail account with a password.
- Any of this by people who did not build Vigil.
- Closing an app, and the notices before it, on a desktop that somebody uses. It worked with calculators in sway, GNOME and
  KDE Plasma, in virtual machines.
- The browser extension with a person at the keyboard for days. On Debian 13 it blocked a site and a search in Firefox ESR and in
  Chromium, and an ally's pause opened the site. Firefox from Mozilla and the Snap packages of Ubuntu were not tried.
- A computer that sleeps, moves between networks and is off for a day. In tests, silence lasted minutes,
  and an alert came.
- The login page of a café or a hotel. It may not open while Vigil filters.
- Thirty days in a row, of anything.

## At the end

Both answer alone first, then compare:

1. Would you go on using it? Why, or why not?
2. What was the worst moment?
3. What did you stop doing, or do elsewhere, because of Vigil?
4. Did an alert ever say something false, or say nothing when it should have?
5. Would you hand this page to a friend? What would you have to explain?

Write the answers into [#639](https://github.com/exokomodo/vigil/issues/639), without names, sites or apps.

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
