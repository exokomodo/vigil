# Before You Join (Draft)

> **Draft. No lawyer has read this, and it is not legal advice.** Text in square brackets is still missing.
> [About these drafts](./README.md).

Read this together, before a device joins Vigil. It is for the person whose devices are watched ("you"), and for the
people who help them ("allies"). Take your time. Ask about whatever is not clear.

## The short version

- Vigil is for people who **choose** it for themselves. Nobody may make you use it.
- It blocks what you and your ally agreed on, and tells your ally when it stops working.
- Your allies see when your devices were silent, how much time you spent in which kind of app, and what you write in Vigil.
- **Whoever runs the server can read nearly all of that too.** It is not locked away from them today.
- **You cannot end it alone quickly or in secret.** Two people can let a device go at once. Alone it takes at least 14 days, works on
  Linux computers only, and all your allies are told right away.
- **Many records stay for as long as you use Vigil and a year after that**, and the others are kept for up to a year. You can have all of it deleted, but only after no device is left in Vigil, and after 14 more days.
- Vigil does not catch everything, and it is not a treatment.

If one of these is not right for you, do not join.

## It has to be your choice

Vigil is made for [adults; the age limit is not decided]. It is not made for watching somebody who does not know about it, or
who did not freely say yes.

Do not set it up for another person if

- they do not know what it does,
- they said yes because they were afraid of what happens if they say no,
- something they need depends on it, such as their home, money, work or contact with their children.

You may say no. You may also say yes now and change your mind later.

### If somebody presses you

Vigil cannot see pressure, and it cannot tell a free choice from a forced one.

- **Talk to somebody outside of it**, whom the person who presses you does not know about or cannot reach.
- **Do not write about it in Vigil.** All of your allies read your check-ins, and the reasons that you give when you ask for
  something. Whoever runs the server can read them too.
- Use a device that Vigil is not on, and that the other person cannot open.
- Services against abuse at home can help with this too: [which ones to name, for each country].
- In danger, call the emergency number of your country.

## What you agree to

### Your ally makes the rules

- Your ally signs the rules, and your device follows them. They decide what is blocked, and which time limits there are.
- **They can change the rules without asking you.** You see each change afterwards.
- They can give other people a role for you. Vigil does not ask you first. You see the names of all your allies on your page.
- You can ask for more blocking, and for exceptions. Your ally decides.

### What it does on your devices

- **Linux is the only system that works as a whole today.** The app for Android was tried in an emulator, and never on a real
  phone. There is nothing usable for iPhone, iPad, Windows and Mac.
- It checks the names of the websites that your device looks up, and blocks some of them.
- It blocks ways around the filter, such as many VPNs. That can also hit a VPN that you need, for example for work. Tell your
  ally before.
- On Linux it can close apps, if the rules say so. **What you did not save in them can be lost.**
- It makes itself hard to remove.

Everybody who uses the same Linux computer is filtered. The time in apps does not say who used it either. So the other people
at that computer have to know about Vigil too.

### What your allies see

| They see | They do not see |
| --- | --- |
| When your device was silent, off, or changed in a way that weakens Vigil | Your screen. Vigil takes no screenshots, and stores and sends no pictures |
| How long you used which kind of app each day. The name of each app is stored too, and your allies can get it | The names of banking and health apps and password managers that Vigil knows. They are stored only as "finance", "health" and so on |
| That the browser was used, and for some pages what kind of website it was | The list of websites that you visit. Neither they nor the server get it |
| The name of a blocked VPN or DNS service that your device looked up, and when | What you type, your messages, and what you searched for |
| A blocked app that was open, how often and when, if the rules close it | |
| What you ask for, such as a website, and the reason that you write | |
| Your check-ins: how you feel, and your note | |

Each ally gets messages about this through a service that they choose, such as email. Most of these messages say only what kind
of thing happened, and when. A summary of the week, with hours for each kind of app, goes to allies who want it.

### What you see

You see your rules, your silent periods, your time by kind of app, your requests and check-ins, the names of your allies, and on which
days each of them opened your record.

**You do not see everything that they see.** Your page does not show

- the list of single events with their details,
- the log of who did what,
- the reason that an ally wrote when they asked to let a device go. You see who asked, and when,
- the private note that an ally can write for themselves about your week. Vigil does not tell you that there is one.

Ask your ally about these.

### What the person who runs the server sees

The server belongs to somebody: perhaps your ally, a church, a group or a company. Here it is [name of the person or group who
runs this server].

**Today that person can read nearly everything that the server stores about you**, also what is meant for your ally only. They
need no account in Vigil for it, because they have the computer with the data and its backups. It is planned to lock the private part, so that only you and
your allies can read it. **That is not built.** Some things will stay readable even then: your name, your allies, your devices,
and when something happened.

Do not join a server that is run by somebody who should not know these things about you.

One more company learns something: a Linux computer asks a DNS service for the address of each website that you open, as every computer
does. With Vigil that is `9.9.9.9`, unless somebody chose another.

## How to stop

**Two people can let a device go at once.** At least two of the people whose keys the device knows have to sign. You are not one
of them, unless you agreed on that. Your device then stops filtering and reporting, usually within 15 minutes.

- **On a Linux computer you can also leave alone**, without a signature and without giving a reason. You wait 14 days, or up to 30 if
  the rules say so. Then you confirm it within 7 days. Your ally cannot stop it. Blocking and reports go on until then.
- **All your allies are told that you are leaving**, on the first day and again later. There is no secret way out, also not for somebody who is
  afraid of an ally. So choose your allies with care, and see [If somebody presses you](#if-somebody-presses-you).
- **Somebody has to name your account for this** when the computer is set up. Ask for it: [an administrator does it](../linux-hardening.md#leave-vigil-alone).
- **On a phone, on Windows and on devices from Apple you cannot leave alone.** That is planned and not built.
- **A device that knows only one key cannot be let go by others**, until a second person was added and 14 days have passed. So name
  three people at the start.
- If they lose their keys, nobody can sign. Ask them now and then whether they still have them.
- If you wipe the device and set it up anew, Vigil is gone from it. Your allies then see it as missing, and that stays in the record.

**What both of you agree on now:** If you say that you want to stop, your allies sign within [number] days, whatever they think
of it. They may ask why. They may not make you wait for a better reason. Vigil cannot make them keep this promise.

## What happens to your data

- The time in apps is deleted after 90 days, unless whoever runs the server chose another number.
- The regular reports of your devices about the protection are deleted after 90 days as well, unless that number was changed. The latest one stays, and those that
  show when an offline code was used. Sign-ins and codes go 30 days after they ended.
- **Sometimes nothing is deleted, also not on time.** You, an ally or whoever runs the server can stop the deletion, for example because of a court case.
  You can do that without your allies being told. Whoever runs the server sees it, also if they are your ally. A law can stop a deletion too, and
  it is possible that nobody may tell you.
- Events, check-ins, answered requests and most of the log are deleted after one year, unless whoever runs the server chose another number. If they
  choose a shorter time, it applies after 14 days, and your page says so.
- **Everything else stays while you have a device with Vigil**: silent periods, rules, weekly reviews, and the part of the log about releases and allies. Vigil keeps some of it so that nobody
  can hide something later.
- **Letting a device go deletes nothing on the server at first.** One year after the last one was let go, the server deletes everything about you, after 14 more days in
  which you can stop it for another year. You and your allies are told. [A lawyer has to look at this before anybody uses it.]
- **You can save a copy of your record** from your page at any time. It says what it leaves out. Your allies can see in the log that you made one.
- **An ally can write private notes about you.** You cannot read them, but the copy says how many there are and by whom.
- **You can have your whole record deleted** on your page, once every device is let go. [A lawyer has to look at this before anybody uses it.] It takes 14 days. All your allies can see it at once, those who have alerts switched on get a message,
  and you can cancel it until then. Then nobody can get it back. A hold stops it. If you cannot sign in, ask whoever runs the server: [who to ask, and how].
- **An ally can have their own account deleted**, once your devices no longer need it. You are told 14 days before. What they did stays in your record, without their name.
- **Your allies make your sign-in codes**, so one of them could ask for the deletion in your name. That is why all of them can see it, and why it takes 14 days.

The [privacy policy](./privacy-policy.md) of the server has the details.

## What Vigil does not promise

- **That it blocks everything.** Lists of websites are never complete, and somebody who tries will find ways around.
- **That it blocks only what it should.** Harmless pages get blocked too.
- **That your ally hears of everything**, or that they look. A message can get lost.
- **That nobody else can read your record.** See above.
- **That it helps.** Vigil is no treatment and no replacement for a doctor, a therapist or a group.
- **That somebody comes in an emergency.** Nobody watches Vigil all the time. A check-in is not a call for help. If you need
  somebody now, call.

## For allies

You are about to see things that are hard to share. So you agree that

- you tell nobody what you see, unless the person said that you may, or somebody is in danger,
- you never use it to punish, shame or control them,
- you keep your signing key safe. Without it a device can stay locked,
- you say what you change in the rules, and why, before you do it,
- you sign when they want to stop, as you agreed above,
- you say so when you cannot do this any more, and help to find somebody else.

Vigil keeps data about you too: your name, email address, when you signed in, on which days you opened the record, and whether you
looked at each week. The person you help sees your name and those days.

## Before you say yes

Answer these together, in your own words. If you cannot answer one, wait.

1. Whose idea was this? What happens if I say no?
2. Who are my allies, and which of them can sign to let a device go?
3. Who runs the server, and may that person know all this about me?
4. What will be blocked, and is there something that I need for work, health or my family?
5. How do I stop, and how many days may it take?
6. Who else uses this computer, and do they know?

[How somebody says yes, and where that is kept. Vigil does not record it today.]

Talk about these questions again after [a month], and then every [half year]. A yes from long ago is not a yes for today.
