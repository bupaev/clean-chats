# CleanChats

> Selectively delete Telegram messages matching a keyword list — locally, on your own machine, without giving any third-party service access to your account.

CleanChats is a small TypeScript tool for journalists, activists, human-rights defenders, and anyone who faces the realistic threat of having their phone searched. It scans your Telegram dialogs against a customizable keyword list and removes matching messages from your side of the conversation, with a dry-run-first workflow and a one-command secret wipe afterwards.

It is **not** a magic OPSEC button. Read the [Threat model](#threat-model) section before you use it.

---

## Table of contents

- [Why this exists](#why-this-exists)
- [Threat model](#threat-model)
- [What it does and does not do](#what-it-does-and-does-not-do)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
  - [Telegram API credentials](#telegram-api-credentials)
  - [Keywords](#keywords)
  - [Chat scope](#chat-scope)
- [Usage](#usage)
  - [1. Dry run](#1-dry-run)
  - [2. Review the log](#2-review-the-log)
  - [3. Apply](#3-apply)
  - [4. Wipe local secrets](#4-wipe-local-secrets)
- [How matching works](#how-matching-works)
- [Deletion semantics](#deletion-semantics)
- [Recommended end-to-end workflow](#recommended-end-to-end-workflow)
- [Limitations](#limitations)
- [Security considerations](#security-considerations)
- [FAQ](#faq)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Disclaimer](#disclaimer)

---

## Why this exists

People in many places face being asked — at airports, borders, checkpoints, or during raids — to unlock and hand over their phones. The contents of a Telegram history can put them, their sources, or their contacts in serious danger. Existing options have problems:

- **Manual deletion** is impractical for years of chat history.
- **Deleting the whole account** is suspicious in itself and destroys legitimate, non-sensitive history.
- **Hosted services** that bulk-delete messages require uploading your auth session to a third-party server. That trades one threat for another.

CleanChats runs entirely on your own machine. The only network it talks to is Telegram's official MTProto API, via the [GramJS](https://gram.js.org/) library. Your session never leaves your computer.

## Threat model

CleanChats is built for one specific threat: **a hostile party gains physical, unlocked access to your phone (or laptop) and reads your Telegram history.**

It is **explicitly not** designed to defend against:

- A subpoena or court order served on Telegram itself. Telegram retains some data; deletion via the API is not equivalent to a court-grade purge.
- A hostile party who has already taken your device.
- A hostile party with access to *the other person's* phone in the conversation.
- Memory forensics on a device that has had Telegram open recently.
- Compromised software on your machine (keyloggers, malware, etc.).
- Subscriptions, contact lists, channel memberships, saved files, or app metadata — these are not message text and CleanChats does not touch them.

If your threat model includes any of the above, CleanChats is **one layer of defense, not the whole strategy.** See [Recommended end-to-end workflow](#recommended-end-to-end-workflow).

## What it does and does not do

**Does:**

- Read your Telegram dialog list.
- For each chat in scope, iterate every message you can see.
- Match each message's text and media caption against your keyword list (case-insensitive substring match).
- Print a summary, write a detailed log, and (with `--apply`) delete matched messages.
- In private 1-on-1 chats, delete *both* your messages and the other party's messages from your client.
- In groups and channels, delete only your own messages (the API does not allow regular members to delete others' messages).
- Securely overwrite and remove its own configuration files when you run `npm run wipe`.

**Does not:**

- Delete voice notes, photos, stickers, video circles, files, or other media that contain no text. They are simply invisible to a text-based filter. You must review and delete those manually.
- Touch your channel subscriptions, contact list, saved messages from non-text content, or "Recent emojis."
- Remove a chat from the chat list. Deleting all messages in a private chat does not delete the chat itself.
- Affect what the other person sees on their device, unless you pass `--revoke`.
- Provide any anonymity. Telegram still sees that you authenticated and made deletion calls.

## Requirements

- **Node.js 18 or newer**
- **Telegram account** with API credentials (free, takes 2 minutes — see below)
- A computer you trust. Ideally not the same phone you're trying to clean.

The tool is tested on macOS, Linux, and WSL. It should work on plain Windows but is not regularly tested there.

## Installation

```bash
git clone https://github.com/<your-username>/cleanchats.git
cd cleanchats
npm install

# create your local config from the templates
cp .env.example .env
cp keywords.example.txt keywords.txt
cp chats.example.txt chats.txt
```

The `.example` files are tracked in git; your working copies (`keywords.txt`, `chats.txt`, `.env`, `.session`) are git-ignored so your personal terms and credentials never end up in a commit. The script runs via `tsx` directly from TypeScript source — there is no build step.

## Configuration

### Telegram API credentials

1. Sign in to https://my.telegram.org/apps with the same phone number as your Telegram account.
2. Create a new application (any name, any short name; platform = "Other").
3. Copy `api_id` and `api_hash` into the `.env` file you created during [Installation](#installation), as `TG_API_ID` and `TG_API_HASH`.

The first time you run the script it will prompt for your phone number, the verification code Telegram sends you, and your two-factor cloud password (if you have one set). Subsequent runs reuse a `.session` file in the repo root.

### Keywords

`keywords.txt` is the heart of the tool. One pattern per line, blank lines and `#` comments allowed. Matching is case-insensitive substring against message text and media caption.

The repository ships a starter dictionary as `keywords.example.txt`. Your working copy is `keywords.txt` (git-ignored). It covers categories such as anti-war language, names of opposition figures, names of "foreign agent" media, "extremist organization" labels, mobilization vocabulary, place names tied to active conflict, and common circumvention tools. **Treat it as a starting point, not a finished list.** Read it, prune what you don't need, add what's specific to your situation.

A few practical tips:

- Prefer **stems** over full words. Russian and other inflected languages have many forms; `путин` matches `Путина`, `Путину`, `путинский`. `войн` matches `война, войне, войну, войны`.
- Substring matching means short words trigger many false positives. Avoid two- or three-letter terms unless they are highly specific.
- Add the names of people, projects, and publications that are specifically incriminating in *your* context. Generic lists cannot know who your sources are.

### Chat scope

By default CleanChats scans every dialog returned by `getDialogs` (up to 500 most recent). To restrict scope, list chats in `chats.txt` (your working copy; `chats.example.txt` is the template shipped with the repo):

```
@somechannel
me
"Family"
123456789
```

Supported forms:

| Line                  | Meaning                                            |
| --------------------- | -------------------------------------------------- |
| `@username`           | Public users, channels, or groups with a username  |
| `me`                  | Saved Messages                                     |
| `"Title in quotes"`   | Exact match on dialog title                        |
| `123456789`           | Numeric chat ID                                    |
| Any other text        | Treated as a title                                 |

Empty file or no `chats.txt` = scan everything.

## Usage

The workflow is **scan → review → apply (or rescan) → wipe**, all in one interactive process. You authenticate and enumerate dialogs *once*; subsequent rescans reuse the same session.

### 1. Run the scanner

```bash
npm run scan          # interactive: summary + menu after scan
npm run scan:verbose  # also prints every matched message as it is found
```

This authenticates (interactive on first run only — afterwards a `.session` file is reused), enumerates dialogs, matches against keywords, writes `scrubber.log` with the full breakdown, and writes `chats.candidates.txt` listing every chat that had at least one hit.

#### Limiting to a date range

By default the scan walks the entire history. To scan only messages from a
certain date onward (or a closed window), pass `--since` / `--until` (format
`YYYY-MM-DD`, local time, `--until` is inclusive of the whole day):

```bash
npx tsx scrubber.ts --since 2024-01-01                    # on/after Jan 1 2024
npx tsx scrubber.ts --since 2024-01-01 --until 2024-06-30 # closed window
```

Through the npm scripts, forward the flags after `--`:

```bash
npm run scan -- --since 2026-01-01
npm run apply -- --since 2025-06-01 --until 2025-12-31
```

Because Telegram is iterated newest→oldest, `--since` lets the scan **stop
early** the moment it crosses below the start date — it does not read the older
bulk of a huge chat. Both flags also work with `--apply` and `--revoke`.

When the scan finishes, you get a menu:

```
What now?
  [a]pply  — delete the N matched messages
  [r]escan — reload keywords.txt / chats.txt and run scan again
  [q]uit   — disconnect and exit, do nothing
>
```

### 2. Review and decide

Open `scrubber.log`. Each match line includes:

- date and time
- the keyword that triggered it
- whether the message is `OWN` or `THEIRS`
- whether it is `DEL` (deletable) or `KEEP` (will not be deleted — others' messages in groups)
- the first ~200 characters of the message

Look for false positives. If a benign keyword is sweeping up too much, **edit `keywords.txt` in another terminal, come back to the prompt, and press `r`** — the script reloads your edits and rescans without asking for the SMS code again.

`chats.candidates.txt` is a drop-in replacement for `chats.txt` that contains only the chats that had hits. Useful when your initial scan covered all dialogs and you now want subsequent rescans to be fast and focused:

```bash
cp chats.candidates.txt chats.txt
# then press [r] at the menu
```

For chats where many messages from *other people* are flagged but cannot be deleted (groups), consider leaving the group manually before crossing borders or attending the risky event. CleanChats reports these in a `UNDELETABLE` count per chat for that reason.

### 3. Apply

Press `a` at the menu and type the literal word `DELETE` to confirm. The script then deletes from the cached scan results — there is no second scan — in batches of 100 with rate-limit friendly delays.

By default deletions use `revoke=false`: the messages disappear from your client only, and the other party sees no change. To also delete for the other side (where Telegram permits — private chats, and your own messages anywhere), pass `--revoke`:

```bash
npx tsx scrubber.ts --revoke
```

Note that `--revoke` produces a "this message was deleted" placeholder visible to your conversation partner — which itself can be a signal you may not want to send.

For non-interactive runs (e.g. cron, headless), pass `--apply` to bypass the menu and go straight to the DELETE prompt after the scan completes:

```bash
npm run apply
```

### 4. Wipe local secrets

When the operation is verified successful and you no longer need the project on disk:

```bash
npm run wipe
```

This overwrites and unlinks `.env`, `.session`, `keywords.txt`, `chats.txt`, `chats.candidates.txt`, and `scrubber.log`. Caveat: on SSDs and journaled filesystems, deleted bytes may persist in low-level storage. For high-stakes scenarios, use full-disk encryption and a dedicated machine.

## How matching works

```
text = (message.message + " " + message.caption).toLowerCase()
match = keywords.some(kw => text.includes(kw))
```

That's the whole rule. Simple and predictable.

The trade-off: substring is permissive (false positives) but reliable for morphologically rich languages. Pull-request alternatives such as full regex mode or whole-word boundaries are welcome — see [Roadmap](#roadmap).

## Deletion semantics

| Chat type                     | Your messages                                    | Other person's messages                          |
| ----------------------------- | ------------------------------------------------ | ------------------------------------------------ |
| Private (1-on-1)              | Deleted (locally; both sides if `--revoke`)      | Deleted (locally; both sides if `--revoke`)      |
| Group / supergroup            | Deleted (locally; both sides if `--revoke`)      | **Not deletable via API** — leave the group      |
| Channel (you are subscriber)  | N/A (you cannot post)                            | **Not deletable via API** — unsubscribe          |
| Saved Messages                | Deleted                                          | N/A                                              |

"Locally" means: the message disappears from your Telegram client on every device you log in with. The other party's clients still hold the message until they themselves delete it, sync to a server that has propagated the deletion, or you use `--revoke`.

## Recommended end-to-end workflow

CleanChats by itself is one tool. A realistic plan to walk through a hostile checkpoint with a phone you intend to hand over should include all of these:

1. **Audit subscriptions and contacts first.** A fully clean message history with subscriptions to opposition media or activist channels still lights up. Unsubscribe / archive / mute *before* the scrub.
2. **Check media manually.** Open the gallery in suspicious chats and delete photos, voice notes, stickers, and forwarded files. CleanChats cannot do this for you.
3. **Scrub other apps.** WhatsApp, Signal, Element/Matrix, iMessage, Mail, browser history, password manager search history, cloud photo backups (iCloud Photos, Google Photos), Notes, screenshots, Downloads, Recents in Files. Each app has its own deletion semantics.
4. **Run CleanChats** in dry-run mode, refine keywords, run with `--apply`.
5. **Log out of Telegram and uninstall the app**, ideally several days before crossing the border. Reinstall on the other side and log in fresh — there is no local cache. This is more effective than any per-message scrub.
6. **Consider a dedicated travel device** with a clean Telegram account and only the apps you actually need on the trip.
7. **Leave behind digital tradecraft tools** if they are themselves incriminating in your jurisdiction (some VPN clients, Tor, secure messengers).

Reputable groups that publish detailed guidance for high-risk users:

- [Access Now Digital Security Helpline](https://www.accessnow.org/help/) — free, multilingual, responds in hours.
- [Electronic Frontier Foundation — Surveillance Self-Defense](https://ssd.eff.org/)
- [Front Line Defenders](https://www.frontlinedefenders.org/)
- [Security in a Box](https://securityinabox.org/)

## Limitations

- **No media deletion.** Voice messages, untranscribed photos, stickers, video circles, and shared files have no searchable text. Delete them manually or delete the whole chat.
- **Bounded by `getDialogs` limit.** The script fetches up to 500 dialogs by default. If you have more, raise the limit in `scrubber.ts` (the constant is right at the start of `main()`).
- **Polls, reactions, and inline-bot results** are not message text and are not scanned.
- **Forwarded messages** retain their original text and *will* be matched, but they also carry a visible "forwarded from" header — reviewing those manually is wise.
- **No undo.** Telegram's deletion is permanent. The dry-run workflow exists for exactly this reason.
- **Does not anonymize.** Telegram observes your API calls. The fact that a user just deleted hundreds of messages is itself a metadata signal an adversary with server access can read.

## Security considerations

- The `.session` file contains an active Telegram authorization. Anyone with read access to it can take over your account from another machine. The script writes it with mode `0600`. Keep it on encrypted storage. Wipe it when you are done.
- The `scrubber.log` is, in effect, a transcript of everything sensitive you sent. It is the most dangerous file in the project. Wipe it as soon as you have verified the apply step.
- `keywords.txt` itself reveals your concerns. Don't ship a customized version into a backup or share it casually.
- Run on a machine you control — not a borrowed laptop, not a work device with endpoint monitoring, not a shared family computer.
- Run in a screened-off environment if possible: full-disk encryption, no cloud sync targeting the working directory (Dropbox, iCloud Drive, OneDrive, Google Drive). Add the project folder to your sync client's exclusion list before cloning.

## FAQ

**Why not just use Redact.dev or another paid service?**
Those services require uploading your Telegram session string to their servers. That widens your trust circle to a US-based commercial entity that can be subpoenaed, breached, or coerced. CleanChats keeps the session local.

**Is my account at risk of getting banned?**
Mass-deletion via the API is not against Telegram's Terms of Service for first-party operations on your own account. The script uses gentle batching and rate limits. There are no reports of bans related to the underlying GramJS / Telethon API calls used here, but no guarantees are possible.

**Can I run this against a corporate / shared Telegram account?**
Technically yes, but probably no — read your employer's policy.

**Does Telegram's "Delete account if away for X" feature do the same thing?**
No. That setting eventually deletes your *entire account*, including the chat list, contacts, and history, after a long inactivity window. CleanChats is for selective scrubbing while you continue to use the account.

**Why not a regex mode?**
The starter dictionary is intentionally conservative and substring-only. Regex makes the keywords file harder to audit and more error-prone. It is on the [Roadmap](#roadmap) — pull requests welcome.

**What if I'm not in a high-risk situation, I just want a clean chat history?**
The tool works fine for that too. You can ignore the threat-model warnings.

## Roadmap

Items welcome as PRs — none are committed timelines.

- [ ] Optional regex mode (`/.../i` per-line in `keywords.txt`)
- [ ] Whole-word match flag for languages without rich morphology
- [ ] Configurable dialog fetch limit
- [ ] Per-chat keyword overrides
- [ ] Optional automated `leave group` for groups exceeding an undeletable-match threshold
- [ ] Audit-only mode: report subscriptions, channel memberships, and contact list (read-only)
- [ ] Encrypted log file (e.g. age / GPG)
- [ ] Tests against the [GramJS test account API](https://core.telegram.org/api/obtaining_api_id#test-credentials)

## Contributing

Issues and pull requests are welcome. Before you open one:

- Keep the tool minimal. The goal is "small, auditable, single-purpose." Features that meaningfully expand the threat-model coverage are great; features that just add knobs are a hard sell.
- Keep dependencies few. New runtime dependencies need a justification.
- Do not include real session strings, real `.env` contents, or real chat data in test fixtures — even synthetic-looking ones get scraped.

If you find a bug that has security impact (e.g. the script deleting the wrong messages, leaking secrets, or failing silently), please open an issue with the `security` label. Do not include reproducing data.

## License

[MIT](LICENSE) — short, permissive, no warranty. Use it, fork it, modify it. If you build something derivative for at-risk users, consider linking back so others can find it.

## Disclaimer

CleanChats is provided "as is" with no warranty of any kind. The authors and contributors accept no responsibility for data loss, account suspension, prosecution, or any other consequence of using this tool. Deletion is irreversible. The tool will not protect you against legal compulsion, sophisticated forensic recovery, server-side data retention, or an adversary who already controls your device. You are responsible for understanding the laws and risks in your jurisdiction before using it.

If you are a journalist, activist, or member of a vulnerable community in immediate danger, please contact a digital security helpline (see [Recommended end-to-end workflow](#recommended-end-to-end-workflow)) before relying on any single tool — including this one.
