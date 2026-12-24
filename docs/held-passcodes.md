# Passcodes a Partner Holds

Some protection depends on a secret that the user must not know. This guide is for the partner (the moderator) who holds it. The console guides you through it under **Passcodes You Hold for Someone**.

| Device | Secret | What it guards |
| --- | --- | --- |
| iPhone or iPad | Screen Time passcode, 4 digits | The Screen Time settings |
| Windows, macOS or Linux computer | Password of the only administrator account | System settings, and other people's accounts |

Whether an unsupervised iPhone should rely on this is not decided ([#37](https://github.com/exokomodo/vigil/issues/37)). What the passcode stops on a real device still has to be measured ([#62](https://github.com/exokomodo/vigil/issues/62)).

The device has to be enrolled first. No Vigil app for iPhone or iPad enrolls itself yet, so for those the device record has to be made through the API.

## What Vigil knows

- **The passcode is created in your browser and stays there.** The page does not send it or store it, and drops it when you finish, cancel, or leave. **Copy** puts an administrator password on your clipboard, which other programs, and devices that share the clipboard, may be able to read.
- **Vigil records** which device, which kind, who holds it, since when, when you last confirmed it, and who takes over.
- **Vigil does not check the device.** The record is what you told it.

## Set a passcode

1. Sign in to the console on your own phone or computer, not on the user's device.
2. Choose the device and press **Set a New Passcode**. Read what the passcode cannot do.
3. Save the passcode in your password manager under the title that the page shows. Leave the entry's website empty. If it names the console, your password manager may offer the passcode when you sign in there, and you would send it to the server.
4. Set it on the device with the steps on the page, where the user can see neither screen.
5. Check that it works, then record that you hold it.

## When the partner changes

The person who held the old passcode still knows it, so the new partner always sets a new one.

1. The holder chooses the new partner and presses **Hand Over**. If the holder has left, a primary moderator can do this, and can name themselves.
2. The holder gives the new partner the current passcode in person. If there are answers to security questions, a FileVault recovery key or an Apple Account for passcode recovery, they need attention too.
3. The new partner signs in, chooses the device and sets a new passcode. Until they record it, the record still names the former holder.
4. The former holder deletes their entry.

If the current passcode is lost, whether it can be replaced depends on the device. See the limits below.

## Reminders

After 180 days without a confirmation, Vigil sends an alert at `WARN` through the alert channels of the user's moderators, and again every 30 days. Find the entry in your password manager, try it on the device, and press **I Still Have It**. There is no need to change a passcode only because it is old.

## Limits

These apply however carefully the passcode is handled. The instructions and limits were taken from the vendor pages listed below on 2026-12-23. They were not tried on real devices.

### iPhone and iPad

- **Four digits are weak.** There are only 10,000 combinations. The passcode can be guessed with enough tries, or seen while you type it.
- **An Apple Account can reset it.** When you set the passcode, the device offers to add an Apple Account for recovery. That account can reset the passcode later, and it need not be the one the device is signed in with. If it is the user's, the passcode protects nothing. Enter your own or skip it.
- **Without that account, a lost passcode is lost.** Apple says that you then cannot remove or reset it.
- **A child in a Family Sharing group is different.** The organizer or a parent manages the passcode from their own device.

Sources: [create, change or remove a Screen Time passcode](https://support.apple.com/guide/iphone/create-change-remove-a-screen-time-passcode-iph272b4c4bd/ios), [set a Screen Time passcode](https://support.apple.com/en-us/126533), [reset a forgotten one](https://support.apple.com/en-us/102677).

### macOS

- **It works only if the user has no administrator account.** An administrator can change the settings of everyone else on the Mac.
- **A login password can be reset from macOS Recovery.** If FileVault is on, this can ask for the recovery key, so hold that key as well. FileVault can also be set up so that an Apple Account unlocks the disk.

Sources: [add a user](https://support.apple.com/guide/mac-help/mchl3e281fc9/mac), [change user settings](https://support.apple.com/guide/mac-help/change-user-settings-mh11774/mac), [change a password](https://support.apple.com/guide/mac-help/change-a-password-or-user-picture-mh35589/mac), [forgotten login password](https://support.apple.com/en-us/102633), [FileVault](https://support.apple.com/guide/mac-help/protect-data-on-your-mac-with-filevault-mh11785/mac).

### Windows

- **It works only if the user's account is a standard one.**
- **Security questions can reset a local account's password** from the sign-in screen, so their answers are as sensitive as the password.
- **Without drive encryption, the files can be reached without a password.** With BitLocker or device encryption, the recovery key may be saved in the Microsoft account that set the computer up.

Sources: [manage user accounts](https://support.microsoft.com/en-us/windows/manage-user-accounts-in-windows-104dc19f-6430-4b49-6a2b-e4dbd1dcdf32), [change or reset a local account password](https://support.microsoft.com/en-us/windows/security/change-or-reset-your-local-account-password-in-windows), [BitLocker countermeasures](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/countermeasures), [BitLocker FAQ](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/faq).

### Linux

The steps are for Ubuntu with its standard desktop. For a computer without an administrator account in the user's hands, see also the [Linux hardening guide](./linux-hardening.md).

- **It works only if the user's account has no administrator rights.** A change takes effect the next time they sign in.
- **Someone at the keyboard may be able to go around it.** Ubuntu's recovery mode, in the boot menu, can open a root command line.

Sources: [change who has administrative privileges](https://help.ubuntu.com/stable/ubuntu-help/user-admin-change.html), [add a user](https://help.ubuntu.com/stable/ubuntu-help/user-add.html), [change a password](https://help.ubuntu.com/stable/ubuntu-help/user-changepassword.html), [recovery mode](https://wiki.ubuntu.com/RecoveryMode).

## License

Dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
