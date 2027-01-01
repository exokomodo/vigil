# What the server operator can read

**Today the operator can read nearly everything that the server stores.** The operator is whoever runs the machine,
or can open the database file or a backup of it. Only offline secrets and the settings of alert channels are encrypted,
and [with a key that the server has](./trust-and-keys.md#server-key-and-master-key).
An [operator account](./server.md#operator-accounts) shows none of it but the names and email addresses of the moderators, and takes nothing away from whoever has the machine.

[#38](https://github.com/exokomodo/vigil/issues/38) plans to change that: devices and browsers would lock private data so that only the user and
their moderators can open it. **None of it is built.** This page is the plan for what will be locked and what will
not. "Private" on this page is a goal and says nothing about how the data is stored: **all data marked private is
still stored in the clear.** The [design](https://github.com/exokomodo/vigil/issues/38#issuecomment-8113329766) has the
reasons and the steps.

## The marks

[`reviewed_fields.txt`](../../crates/vigil-server/testdata/reviewed_fields.txt) lists every column of the database
with a mark. It is the only list of single columns.

| Mark | Meaning |
| --- | --- |
| `clear` | The server needs it, or it says little about the person. The operator can read it, also after #38 |
| `private` | The operator is not meant to read it. Today they can |
| `partly` | It mixes both, or only some of its rows are private. #38 has to separate them. Today the operator can read all of it |

`crates/vigil-server/tests/image_data_schema.rs` fails when a column is missing from the list or has no mark. It
cannot tell whether a mark is right, so a reviewer has to. The marks cover the database only. The `field` lines in
the same file, for messages and answers, have none: a value in a message has the mark of the column where it ends up.
The version of the operating system and of the client in a heartbeat ends up in none, and counts as clear.

**A new column** is `private` if it can say what somebody did, wrote, visited, used or asked for, or when they used an
app. It is `clear` only if the server cannot do its work without it. If in doubt, take `private`. Making the server
depend on a private column is something that #38 would have to undo.

## What is meant to become private

| Data | Tables | What will stay clear |
| --- | --- | --- |
| Time in apps and on websites, limit events | `usage_records`, `usage_hours`, `usage_events`, `usage_status` | The device, the day and the hour, so that old usage can be deleted |
| Goals that a person set for themselves | `habit_goals` | Whose goal it is, and its ID |
| Details of events | `tamper_events` | Time, severity and kind, because alerts depend on them. The kind of a content finding is private, also with its action in the short-lived count of repeated alerts (`alert_groups`), and the few details that the server acts on, such as the length of an offline pause, are clear |
| Counters of lookups and blocks | `heartbeats` | Everything else in a heartbeat |
| Mood and note of a check-in | `check_ins` | Who wrote it, and when. For [a request to get in touch](./protocol.md#asking-an-ally-to-get-in-touch) also the device and when the button was pressed (`check_in_asks`) |
| What an access request is for, and why | `access_requests` | Device, length, state and times |
| Note of a weekly review, and how many days of usage there were | `weekly_reviews` | Whose week it was, who reviewed it and when, because missed weeks depend on it |
| A suggestion of what to block, its note and the answer | `block_suggestions` | State and times |
| The site or app of a grant, and the reason | `unlock_grants` | The kind of grant and its times, because a pause must stay visible |
| When an approval for one use was used | `grant_uses` | The ID of the grant, and when the device last reported on it |
| Sites, apps, categories, limits and curfews in a policy | `policies` | Version, validity, heartbeat interval, grace and the digest of the block list |
| The reason for a release | `quorum_requests`, `quorum_approvals` | Everything else, because the server counts signatures |
| Findings that need usage | `cross_check_findings` | Findings from the home DNS gateway |
| The name of a device | `devices` | Its ID and platform |
| Rows that a hold keeps past their end date | `kept_rows` | The person, the table and the time. The text has everything of the row |

## What stays readable

- **That something happened, and when.** Heartbeats, silences, severity and the kinds of events stay clear. Without
  them the server could not notice that a device went dark, or tell anybody.
- **Accounts.** Names and emails of moderators and users, and who is assigned to whom. The [page of the operator](./server.md#turning-off-a-moderators-sign-in)
  shows those of moderators and whether each can sign in, and never who is assigned to whom.
- **Holds.** That there is one, its kind and who set it. Without that the server could delete what it has to keep. The operator
  also sees those that are [hidden from allies](./server.md#hidden-holds).
- **End dates.** How long data is kept, and up to which day [entries of a person were deleted](./server.md#what-is-deleted-on-schedule).
- **Leaving alone.** That a person [is leaving](./server.md#leaving-alone), how far it is, and which ally has seen it. The server has
  to tell the allies and to check the wait. A notice has no field for a reason.
- **Deletions of a record.** When somebody asked for one or the server started it, what became of it, and afterwards the random ID that the person had. A
  [restored backup](./server.md#the-list-for-backups) needs that.
- **Deletions of an ally's account.** The same, and [whom the ally helped](./server.md#deleting-an-allys-account). The name and the email address are gone afterwards.
- **The audit log**, which has identifiers and no content. [`audit_details.txt`](../../crates/vigil-server/testdata/audit_details.txt)
  lists what each entry may have. Entries of earlier versions stay as they were written. Before that list, those
  about a check-in of the user had the mood.

Two parts of Vigil cannot be covered by #38, because the server itself takes part in them:

- **The home DNS gateway.** The server has to read a lookup to answer it. It stores no lookup, and `/dns-query` links
  none to a device. A query to the [secret profile of a device](./server.md#dns-profiles-of-devices) records only when the
  device's last query was. But the operator could record the lookups, with the address they come from, and on a profile
  the device they belong to. Filtering on the device avoids that.
- **Apple MDM.** The server is one end of Apple's protocol. It sees the commands and the answers, and stores both in
  `mdm_commands`. An answer can be the list of installed apps.

## What must not be promised

- **Not now:** that records are encrypted, or that only the moderator can read them.
- **Not when records are locked either:** that the operator can never read them. The server also delivers the web
  console that would open them, and whoever changes the program could change that page. Until the
  page comes from somewhere else, the promise is: whoever looks into the database or a backup cannot read
  the locked records.
- **Not about old records.** Locking begins with new ones. Events from before stay readable, because rows of
  `tamper_events` are never rewritten.
