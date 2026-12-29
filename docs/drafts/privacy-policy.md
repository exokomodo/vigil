# Privacy Policy for a Vigil Server (Draft Template)

> **Draft. No lawyer has read this, and it is not legal advice.** It is a template for whoever runs a server for other people.
> Text in square brackets is still missing. [About these drafts](./README.md).

This page says what this Vigil server stores, who can read it, how long it stays, and what you can ask for.

"You" are the person whose devices are watched. An "ally" is somebody who helps you and signs your rules. Allies find what
is stored about them [further down](#data-about-allies).

## Who is responsible

- Responsible for this server: [name of the person or organization]
- Address: [address and country]
- Questions, and requests about your data: [email address or another way]
- [A person for data protection, if one is needed]

The people who write the Vigil software do not run this server and get no data from it, unless they are named here.

## Who can read it

| Who | What |
| --- | --- |
| You | Your page in Vigil, which shows most of it and not all |
| Your allies | Your record. An ally who may only read sees nearly the same, but cannot change anything |
| **Whoever runs this server** | **Nearly everything that is stored.** They can open the database and its backups. Vigil does not prevent this today |
| Other people with access to the server | The same: [who that is, such as a hosting company or a helper] |

**Your records are not encrypted in the database.** Vigil encrypts only the settings of the allies' alert channels and one secret for each
device, and the key for that is on the server too. Passwords are stored in a form from which they cannot be read back.

There are accounts for operators, which show only how the server is doing. Such an account shows no record. That does not
stop a person who has the server itself. It is planned to lock the private part of your record, so that a look into the database shows
nothing of it. It is not built, and it will not cover everything. This page has to be changed when it is.

## What is stored about you

| What | Kept for |
| --- | --- |
| Your name, and your email address if somebody entered it | No end date |
| Who your allies are and what they may do | No end date |
| Your devices: a name, the system, when each was set up and last heard from, how well it is protected | No end date |
| A report about every 15 minutes, or as often as the rules say: how the protection is doing, and how many lookups were made and blocked. It does not have the names that were looked up | [90] days. The latest one of each device stays, and the one before each use of an offline code |
| Silent periods, with start and end | No end date. Vigil refuses to change or delete them |
| Events, such as a changed setting or a lookup of a blocked VPN or DNS service, with the name of that service. With some rules also which blocked app was open, how often and when | [One year]. The latest report about how each thing on a device stands stays, and so do uses of an offline code during a silent period |
| Browsers from a fixed list that are installed without Vigil's settings | No end date |
| Time in each app by the hour, by the name of the app. Known banking and health apps and password managers only by their kind | [90] days |
| Reached time limits, with the app or kind | [90] days |
| Goals that you set for your time in apps. No page shows them to your allies, but one who signs in as you, or who runs the server, can see them | Until you change or remove them |
| Your check-ins, with mood and note | [One year] |
| What you asked for, such as a website or an app, with your reason and the answer | [One year] after the answer |
| Your suggestions of what to block, with notes and answers | [One year] after the answer |
| All versions of your rules. They say what is blocked for you, and that can say something about your health or your sex life | No end date |
| Weekly reviews by your allies, with their private notes. You are not told of these notes | No end date |
| Your sign-ins, the codes for them, and the codes that set up a device | 30 days after they ended or were used |
| A log of who did what, such as signing in or opening your record. The entry for a check-in says that there was one, and not your mood. [Only if this server ran an earlier version: older entries can still have the mood that you chose, and stay as they are.] | [One year]. Entries about releasing a device, who your allies are, end dates, holds and deletions have no end date |

[If Apple devices are managed through this server: commands to the device and its answers, which can hold the list of installed
apps. No end date.]

"No end date" means that Vigil does not delete it while you have a device with Vigil.

**One year after your last device was released, the server deletes everything about you by itself.** It takes 14 more days, and your page says so. All your allies can
see it, those who have alerts switched on get a message, and you get an email if [the server can send any and has your address]. You can keep your record for
another year with a button on your page. If you never had a device with Vigil, nothing is deleted this way, and you have to ask.
[A lawyer has to look at this time before anybody uses it.]

Whoever runs the server can change these times for everybody. A shorter time applies after 14 days at the earliest, and your page and your allies' page say so. Your allies
also get a message if they switched alerts on, and you get an email if [the server can send any and has your address]. Your page says for each list
before which day older entries were deleted.

**A hold stops every deletion.** An ally can set one for 90 days and renew it twice, and you and all your allies see that. You can set one yourself, and
your allies are not told. Whoever runs the server can set one because of a court case. Until 30 days after the last hold ended, data
stays past the times above, where no page shows it. The server stores that there is a hold, its kind and who set it, with no end date. **A law can stop a deletion, and we may not be allowed to tell
you.** So nobody can promise you that there is no hold.

**Not stored on the server:** screenshots, pictures, what you type, your messages, and the list of websites you visit. If an app or
a person sends a picture by mistake, the server is made to recognize and remove or refuse it. That does not catch every form of picture.

## What stays on your device

- Vigil's extension for browsers notes the time on each website for about a month, in the browser. The names do not leave your device.
  The server gets only the time for each kind of website, and only from Linux.
- If your rules begin with a learning week, your Linux computer notes the sites that would be blocked. The list is deleted 14
  days after the blocking starts. The person whose account is set up for it can read the whole list, also what others opened on that computer.
- A Linux computer keeps a file about the release after Vigil has ended there.

## Who else gets something

| Who | What |
| --- | --- |
| The DNS service that a Linux computer uses, by default `9.9.9.9` | The name of every allowed website or service that the computer looks up, and its internet address. [Name of the service, if another one is set] |
| The services over which your allies get alerts, such as an email provider or ntfy | The kind of event, the time, and IDs of you and your device. No name and no text of yours. For allies who chose it, also the weekly summary with hours by kind of app |
| The publishers of the lists of blocked sites, unless the server was told not to fetch them | The address of this server, once a week. Nothing about you |
| [The company where the server or its backups are] | [The data on them] |

This server does not sell data and shows no ads. [Whoever runs the server confirms this, or changes it.]

The web server in front of Vigil can keep a log with internet addresses and times: [whether it does, and for how long].

The console uses no cookies to follow you. It keeps your sign-in in the browser until you sign out.

## Backups

Copies of the database are kept for [30 days]. What was deleted from the database can still be in a copy until then.

## Why this data is used

Your data is used to filter your devices, to tell your allies when that stops working, and to show you and them your record.

[Legal basis, for each kind of data. Some of it can be about health, sex life or beliefs, for which stricter rules apply in some countries.
A lawyer has to write this part.]

## What you can ask for

[Which rights you have depends on the country. A lawyer has to complete this part.] What this server can do today:

- **See it.** Your page shows most of your record. You need a code from an ally to sign in.
- **Get a copy.** Your page makes one at the push of a button: a page to read and a file for programs. It says what it leaves out
  and why, such as passwords, the addresses of your allies and the text of their private notes. If you cannot sign in, ask an ally for a code.
- **Correct it.** An ally can change the name of a device. Vigil has no way to change your name or a text that was sent.
- **Delete it.** [A lawyer has to look at this before anybody uses it.] You can have your whole record deleted on your page, once all your devices are let go. It takes 14 days, all
  your allies can see it, those who have alerts switched on get a message, and you can cancel it until then. A hold stops it, and nobody may be able to tell you why. If you cannot sign in, whoever runs the server can do it
  for you. [Who to ask, and within how many days.]
  What stays: that a record was deleted, with the date and random numbers, the date for each ally who had access, messages that were sent, and files that somebody saved.
- **Stop it.** [Letting a device go](./consent.md#how-to-stop) takes two people. It ends new reports and deletes nothing.

Vigil deletes only three things of your record without being asked: the time in apps and the regular reports after [90] days each, and
sign-ins and codes 30 days after they ended. A [hold](#what-is-stored-about-you) stops that.

[Where to complain if you do not agree with an answer.]

## Data about allies

The server stores for each ally: name, email address, the password in a form that cannot be read back, the public signing key, when they
signed in, what they did, on which days they opened a record, whether they reviewed each week, when they last proved that they have their key, and where
their alerts go. The last one is encrypted, with a key that the server has. Except for ended sign-ins, which go after 30 days, none of it has an end date.

**An ally can have their account deleted.** [A lawyer has to look at this before anybody uses it.] It takes 14 days, and it is only possible when nobody needs the ally any more.
The people they help and the other allies are told. The name, the address, the password, the alerts and the private notes go. What the ally did stays in the
records of the people they helped, without the name, and so does the public key. A hold can keep parts for longer, and we may not be allowed to tell the ally.

The person they help sees the ally's name, when they opened the record by day, which weeks they reviewed, and when they
last proved their key. Other allies of that person see the ally's name and role, and what they did for that person.

## Children

[The age limit, and what happens if somebody younger is found to use this server.]

## Changes

[How people hear of a change to this page, and how long before it counts.]

Last changed: [date]
