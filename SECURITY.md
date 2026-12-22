# Security Policy

Vigil is accountability and content-filtering software. Resisting tampering is what it is for, so
weaknesses in that resistance are security problems, and we want to hear about them.

## Supported versions

Only the latest release receives fixes. See the
[releases page](https://github.com/exokomodo/vigil/releases) for the current version. If you found
the problem in an older release, please check whether it still happens on the latest release or on
`main`.

## Reporting a vulnerability

Report it privately through GitHub:
<https://github.com/exokomodo/vigil/security/advisories/new>

Do not open a public issue, pull request or discussion about it. If the private form is not
available to you, open an issue that only asks the maintainers for a private channel, with no
details about the problem.

Please include:

- what an attacker can do, and who the attacker is (protected user, moderator, someone on the
  network, anyone on the internet);
- the component and version (`vigilctl version`), operating system and how the device is set up,
  including its protection tier and whether the protected user has administrator or root access;
- steps to reproduce, or a proof of concept;
- what the moderator saw: any alert, tamper event or missed heartbeat, or nothing at all;
- a suggested fix, if you have one.

Test only against devices, servers and accounts that you own or have permission to test. Remove
other people's data, keys and tokens from anything you send.

## What to expect

A maintainer will acknowledge the report in the private advisory, may ask follow-up questions and
will tell you whether we consider it a vulnerability. We follow coordinated disclosure: please keep
the details private while we work on a fix, and we will agree with you on when to publish the
advisory. We will credit you if you want to be credited.

## Scope

These count as vulnerabilities:

- silently disabling, bypassing or uninstalling protection;
- making a device go dark without the moderator getting a record or alert;
- doing something that needs moderator authority without it, such as releasing a device or changing
  its policy;
- forging or tampering with a signed policy, a release grant or a published release;
- reading or changing another user's data.

Some bypasses may be working as designed. No software can make a device that a person fully controls
impossible to tamper with. The platform hardening guides in [docs/](./docs/README.md) describe
protection tiers and what each one can and cannot stop. A bypass that needs full control of the
device (administrator or root access, or wiping or replacing the hardware) and that is reported
loudly to the moderator may be expected behaviour for that tier. If it goes unreported, or works on a
device hardened as the guide for its tier describes, report it. If you are unsure, report it
privately and let us decide.

Hardening ideas and concerns that cannot be exploited are welcome as public issues using the
security issue form.
