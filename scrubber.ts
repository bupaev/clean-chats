/**
 * CleanChats — selective Telegram message scrubber.
 *
 * Modes:
 *   tsx scrubber.ts              # dry-run: scan and print, do nothing
 *   tsx scrubber.ts --apply      # actually delete (asks for confirmation)
 *   tsx scrubber.ts --verbose    # show every match
 *   tsx scrubber.ts --wipe-secrets  # securely remove .env / .session / keywords / chats
 *
 * Date range (optional, only messages within the window are scanned):
 *   tsx scrubber.ts --since 2024-01-01           # only messages on/after this date
 *   tsx scrubber.ts --since 2024-01-01 --until 2024-06-30  # a closed window
 *   Dates are YYYY-MM-DD (interpreted in local time, --until is inclusive of
 *   the whole day). Because Telegram is iterated newest→oldest, --since lets
 *   the scan stop early instead of walking the entire history.
 *
 * Files:
 *   .env          API credentials (TG_API_ID, TG_API_HASH)
 *   keywords.txt  one keyword per line, # for comments, case-insensitive substring match
 *   chats.txt     optional: limit scan to listed chats; empty = ALL dialogs
 *   .session      saved auth session (auto-created after first login)
 *
 * Threat model notes (read these):
 *   • Default deletion is `revoke=false`: hides on YOUR side only, no broadcast.
 *     The other party still sees the message on their device. Use --revoke to
 *     also delete from their side (for private chats this works on their msgs;
 *     it produces a "deleted message" placeholder visible to them).
 *   • In groups/supergroups, regular members CANNOT delete other people's
 *     messages — neither for them nor for themselves — via the API. The script
 *     reports them; the only way to remove them from your view is to LEAVE the
 *     group. Do that manually after reviewing the report.
 *   • Voice messages, photos without captions, documents — have no text and
 *     will NOT be matched. Review media in flagged chats manually.
 */

import { TelegramClient, Api } from "telegram";
import { StringSession } from "telegram/sessions";
import { LogLevel } from "telegram/extensions/Logger";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import * as readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import "dotenv/config";

const ROOT = __dirname;
const SESSION_FILE = path.join(ROOT, ".session");
const KEYWORDS_FILE = path.join(ROOT, "keywords.txt");
const CHATS_FILE = path.join(ROOT, "chats.txt");
const CHATS_CANDIDATES_FILE = path.join(ROOT, "chats.candidates.txt");
const LOG_FILE = path.join(ROOT, "scrubber.log");

const args = process.argv.slice(2);
const APPLY = args.includes("--apply");
const VERBOSE = args.includes("--verbose");
const REVOKE = args.includes("--revoke");
const WIPE = args.includes("--wipe-secrets");

// --since / --until accept a YYYY-MM-DD value in the following arg.
// SINCE is the start of that day (00:00 local); UNTIL is the end of that day
// (23:59:59 local) so the bound is inclusive. Stored as unix seconds to match
// Telegram's msg.date. null = unbounded on that side.
function readDateFlag(flag: string, endOfDay: boolean): number | null {
  const i = args.indexOf(flag);
  if (i === -1) return null;
  const raw = args[i + 1];
  if (!raw || raw.startsWith("--")) {
    console.error(`${flag} needs a date argument, e.g. ${flag} 2024-01-01`);
    process.exit(1);
  }
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw.trim());
  if (!m) {
    console.error(`${flag} must be YYYY-MM-DD (got "${raw}")`);
    process.exit(1);
  }
  const [, y, mo, d] = m;
  const dt = endOfDay
    ? new Date(+y, +mo - 1, +d, 23, 59, 59, 999)
    : new Date(+y, +mo - 1, +d, 0, 0, 0, 0);
  return Math.floor(dt.getTime() / 1000);
}

const SINCE = readDateFlag("--since", false);
const UNTIL = readDateFlag("--until", true);
if (SINCE !== null && UNTIL !== null && SINCE > UNTIL) {
  console.error("--since is after --until; nothing would match.");
  process.exit(1);
}

type ChatTarget = { kind: "username" | "id" | "title" | "me"; value: string };

type MatchRecord = {
  msgId: number;
  date: Date;
  text: string;
  isOwn: boolean;
  matchedKeyword: string;
};

type ChatReport = {
  title: string;
  kind: "user" | "group" | "channel" | "unknown";
  scanned: number;
  matches: MatchRecord[];
  undeletable: MatchRecord[]; // others' messages in groups
};

async function main() {
  if (WIPE) return wipeSecrets();

  const apiId = parseInt(process.env.TG_API_ID || "", 10);
  const apiHash = process.env.TG_API_HASH || "";
  if (!apiId || !apiHash) {
    console.error("Missing TG_API_ID / TG_API_HASH. Copy .env.example to .env and fill in from https://my.telegram.org/apps");
    process.exit(1);
  }

  // ---- auth (once for the whole session) ----
  let sessionStr = "";
  try {
    sessionStr = (await fs.readFile(SESSION_FILE, "utf-8")).trim();
  } catch { /* first run */ }

  const client = new TelegramClient(new StringSession(sessionStr), apiId, apiHash, {
    connectionRetries: 5,
    autoReconnect: true,
  });
  client.setLogLevel(LogLevel.ERROR);

  const rl = readline.createInterface({ input, output });
  await client.start({
    phoneNumber: async () => (await rl.question("Phone (with country code, e.g. +79991234567): ")).trim(),
    password: async () => (await rl.question("2FA cloud password (empty if none): ")).trim(),
    phoneCode: async () => (await rl.question("SMS / Telegram code: ")).trim(),
    onError: (err) => console.error("auth error:", err),
  });

  if (!sessionStr) {
    await fs.writeFile(SESSION_FILE, client.session.save() as unknown as string, { mode: 0o600 });
    console.log("Saved .session (mode 0600)");
  }

  const me = await client.getMe();
  const myId = (me as Api.User).id.toString();

  // ---- scan / rescan / apply loop ----
  // Auth + dialog enumeration happen above ONCE. Each iteration reloads
  // keywords.txt and chats.txt fresh so the user can edit them between
  // scans (to drop false positives, narrow scope, etc.) without restarting.
  let action: "apply" | "quit" = "quit";
  let lastReports: ChatReport[] = [];
  let lastSelected: any[] = [];

  while (true) {
    const keywords = await loadKeywords();
    if (keywords.length === 0) {
      console.error(`No keywords loaded from ${KEYWORDS_FILE}`);
      process.exit(1);
    }
    console.log(`\nLoaded ${keywords.length} keywords`);

    const targets = await loadChatTargets();
    if (targets.length === 0) console.log("No chats.txt — scanning ALL dialogs");
    else console.log(`chats.txt: ${targets.length} target(s)`);

    if (SINCE !== null || UNTIL !== null) {
      const from = SINCE !== null ? new Date(SINCE * 1000).toISOString().slice(0, 10) : "beginning";
      const to = UNTIL !== null ? new Date(UNTIL * 1000).toISOString().slice(0, 10) : "now";
      console.log(`Date window: ${from} → ${to} (messages outside are ignored)`);
    }

    // refetch dialog list each scan so newly-added chats in chats.txt resolve
    console.log("Fetching dialog list...");
    const dialogs = await client.getDialogs({ limit: 500 });
    const selected = targets.length === 0 ? dialogs : dialogs.filter((d) => matchesTarget(d, targets, myId));
    console.log(`Will process ${selected.length} dialog(s)`);

    // ---- scan ----
    const reports: ChatReport[] = [];
    const startedAt = Date.now();
    const logLines: string[] = [`[${new Date().toISOString()}] CleanChats scan (revoke=${REVOKE})`];

    for (const dialog of selected) {
      const title = (dialog.title || dialog.name || "(no title)").toString();
      const kind: ChatReport["kind"] = dialog.isUser ? "user" : dialog.isChannel ? "channel" : dialog.isGroup ? "group" : "unknown";

      console.log(`\n[${title}] ${kind}`);

      // fetch total message count up-front so we can show progress / ETA
      let totalCount = 0;
      try {
        const head = await client.getMessages(dialog.id, { limit: 1 });
        totalCount = (head as any).total ?? 0;
      } catch { /* leave 0 = unknown */ }
      process.stdout.write(`  total: ${totalCount > 0 ? totalCount.toLocaleString() : "unknown"} — scanning...`);

      let scanned = 0;
      const matches: MatchRecord[] = [];
      const undeletable: MatchRecord[] = [];
      const chatStart = Date.now();
      let lastProgress = chatStart;

      const printProgress = (force = false) => {
        const now = Date.now();
        const interval = VERBOSE ? 5000 : 1500;
        if (!force && now - lastProgress < interval) return;
        lastProgress = now;
        const elapsedSec = Math.max(0.001, (now - chatStart) / 1000);
        const rate = scanned / elapsedSec;
        const hits = matches.length + undeletable.length;
        let line: string;
        if (totalCount > 0) {
          const pct = Math.min(100, (scanned / totalCount) * 100);
          const remaining = Math.max(0, totalCount - scanned);
          const etaSec = rate > 0 ? remaining / rate : Infinity;
          line = `  ${scanned.toLocaleString()}/${totalCount.toLocaleString()} (${pct.toFixed(1)}%) · ${rate.toFixed(0)} msg/s · ETA ${formatDuration(etaSec)} · hits=${hits}`;
        } else {
          line = `  ${scanned.toLocaleString()} scanned · ${rate.toFixed(0)} msg/s · hits=${hits}`;
        }
        if (VERBOSE) console.log(line);
        else process.stdout.write(`\r${line}${" ".repeat(Math.max(0, 110 - line.length))}`);
      };

      try {
        for await (const msg of client.iterMessages(dialog.id, { limit: undefined })) {
          // Date window. iterMessages yields newest→oldest, so:
          //   • messages newer than --until are skipped (we're not there yet);
          //   • once we drop below --since, every remaining message is older,
          //     so we stop iterating this dialog entirely.
          const msgDate = msg.date || 0;
          if (UNTIL !== null && msgDate > UNTIL) continue;
          if (SINCE !== null && msgDate < SINCE) break;

          scanned++;
          const text = extractSearchableText(msg);

          if (text.trim()) {
            const hit = keywords.find((kw) => text.includes(kw));
            if (hit) {
              const fromIdAny = (msg as any).fromId ?? (msg as any).senderId ?? null;
              const fromIdStr = fromIdAny ? String((fromIdAny as any).userId ?? (fromIdAny as any).value ?? fromIdAny) : "";
              const isOwn = !!fromIdStr && fromIdStr === myId;

              const rec: MatchRecord = {
                msgId: msg.id,
                date: new Date((msg.date || 0) * 1000),
                text: (msg.message || "").slice(0, 200),
                isOwn,
                matchedKeyword: hit,
              };

              // In groups/channels, only own messages can be deleted via the API.
              // In private (user) chats, we can delete both sides locally with revoke=false.
              const canDelete = kind === "user" ? true : isOwn;
              if (canDelete) matches.push(rec);
              else undeletable.push(rec);

              if (VERBOSE) {
                console.log(`\n  HIT [${hit}] ${isOwn ? "(own)" : "(theirs)"} ${rec.date.toISOString()} ${canDelete ? "→ deletable" : "→ undeletable"}\n  ${rec.text.slice(0, 120)}`);
              }
            }
          }

          printProgress();
        }
      } catch (e: any) {
        console.log(`\n  ERROR scanning: ${e?.message || e}`);
        logLines.push(`ERROR scan ${title}: ${e?.message || e}`);
        continue;
      }

      const totalSec = ((Date.now() - chatStart) / 1000).toFixed(1);
      const finalLine = `  done: scanned=${scanned} hit=${matches.length} undeletable=${undeletable.length} (${totalSec}s)`;
      if (VERBOSE) console.log(finalLine);
      else process.stdout.write(`\r${finalLine}${" ".repeat(60)}\n`);
      reports.push({ title, kind, scanned, matches, undeletable });
    }

    // ---- summary ----
    console.log("\n\n========== SUMMARY ==========");
    let totalScanned = 0, totalDeletable = 0, totalUndeletable = 0;
    for (const r of reports) {
      if (r.matches.length === 0 && r.undeletable.length === 0) continue;
      console.log(`\n[${r.title}] (${r.kind})`);
      console.log(`  scanned: ${r.scanned}`);
      if (r.matches.length > 0) console.log(`  deletable matches: ${r.matches.length}`);
      if (r.undeletable.length > 0) console.log(`  UNDELETABLE (others' in group): ${r.undeletable.length}  ← consider leaving this group manually`);
      totalScanned += r.scanned;
      totalDeletable += r.matches.length;
      totalUndeletable += r.undeletable.length;
    }
    console.log(`\nTotal: scanned=${totalScanned}, deletable=${totalDeletable}, undeletable=${totalUndeletable}`);
    console.log(`Time: ${((Date.now() - startedAt) / 1000).toFixed(1)}s`);

    // write log
    for (const r of reports) {
      logLines.push(`${r.title}\t${r.kind}\tscanned=${r.scanned}\tdeletable=${r.matches.length}\tundeletable=${r.undeletable.length}`);
      for (const m of r.matches) logLines.push(`  DEL  ${m.date.toISOString()} [${m.matchedKeyword}] ${m.isOwn ? "OWN" : "THEIRS"} ${m.text}`);
      for (const m of r.undeletable) logLines.push(`  KEEP ${m.date.toISOString()} [${m.matchedKeyword}] THEIRS ${m.text}`);
    }
    await fs.writeFile(LOG_FILE, logLines.join("\n"), { mode: 0o600 });
    console.log(`Log: ${LOG_FILE}`);

    // candidates: chats with at least one match — drop-in chats.txt for narrower next scans
    const candidates = reports
      .filter((r) => r.matches.length > 0 || r.undeletable.length > 0)
      .map((r) => `"${r.title}"  # ${r.kind}, deletable=${r.matches.length}, undeletable=${r.undeletable.length}`);
    if (candidates.length > 0) {
      const lines = [
        `# Auto-generated by CleanChats from the last scan.`,
        `# Chats listed below had at least one keyword match.`,
        `# Copy this file as chats.txt to scope subsequent scans only to these chats.`,
        ``,
        ...candidates,
      ];
      await fs.writeFile(CHATS_CANDIDATES_FILE, lines.join("\n"), { mode: 0o600 });
      console.log(`Candidates: ${CHATS_CANDIDATES_FILE} (${candidates.length} chats)`);
    }

    lastReports = reports;
    lastSelected = selected;

    // ---- prompt: apply / rescan / quit ----
    if (totalDeletable === 0 && totalUndeletable === 0) {
      console.log("\nNo matches found.");
    }

    if (APPLY && totalDeletable > 0) {
      // --apply flag: skip the menu, go straight to the DELETE confirmation
      action = "apply";
      break;
    }

    const choice = (await rl.question(
      `\nWhat now?\n` +
      `  [a]pply  — delete the ${totalDeletable} matched messages\n` +
      `  [r]escan — reload keywords.txt / chats.txt and run scan again\n` +
      `  [q]uit   — disconnect and exit, do nothing\n` +
      `> `
    )).trim().toLowerCase();

    if (choice === "a" || choice === "apply") { action = "apply"; break; }
    if (choice === "q" || choice === "quit" || choice === "") { action = "quit"; break; }
    // any other input (including 'r') → rescan
    console.log("\nReloading keywords.txt / chats.txt and rescanning...");
  }

  // ---- apply (after the loop, using cached scan results — no re-scan) ----
  if (action === "apply" && lastReports.length > 0) {
    const totalDeletable = lastReports.reduce((sum, r) => sum + r.matches.length, 0);
    if (totalDeletable === 0) {
      console.log("\nNothing to delete.");
    } else {
      const confirm = (await rl.question(`\nDelete ${totalDeletable} messages now? (revoke=${REVOKE}) [type DELETE to confirm]: `)).trim();
      if (confirm !== "DELETE") {
        console.log("Aborted.");
      } else {
        console.log("Deleting...");
        let deleted = 0;
        for (const r of lastReports) {
          if (r.matches.length === 0) continue;
          // resolve dialog by title (entity reuse)
          const dialog = lastSelected.find((d) => (d.title || d.name) === r.title);
          if (!dialog) continue;
          const ids = r.matches.map((m) => m.msgId);
          for (let i = 0; i < ids.length; i += 100) {
            const batch = ids.slice(i, i + 100);
            try {
              await client.deleteMessages(dialog.id, batch, { revoke: REVOKE });
              deleted += batch.length;
              process.stdout.write(`\r  deleted ${deleted}/${totalDeletable}`);
              await sleep(400); // gentle on rate limits
            } catch (e: any) {
              console.log(`\n  delete error in [${r.title}]: ${e?.message || e}`);
            }
          }
        }
        console.log(`\nDone. Deleted ${deleted}/${totalDeletable}.`);
        console.log(`\nWhen finished and verified, run:  npm run wipe`);
        console.log(`That removes .env, .session, keywords.txt, chats.txt and scrubber.log.`);
      }
    }
  }

  await client.disconnect();
  rl.close();
}

// ----------------- helpers -----------------

async function loadKeywords(): Promise<string[]> {
  try {
    const raw = await fs.readFile(KEYWORDS_FILE, "utf-8");
    return raw
      .split("\n")
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && !s.startsWith("#"))
      .map((s) => s.toLowerCase());
  } catch {
    return [];
  }
}

async function loadChatTargets(): Promise<ChatTarget[]> {
  try {
    const raw = await fs.readFile(CHATS_FILE, "utf-8");
    const out: ChatTarget[] = [];
    for (const lineRaw of raw.split("\n")) {
      const line = lineRaw.trim();
      if (!line || line.startsWith("#")) continue;
      if (line === "me") out.push({ kind: "me", value: "me" });
      else if (line.startsWith("@")) out.push({ kind: "username", value: line.slice(1).toLowerCase() });
      else if (/^-?\d+$/.test(line)) out.push({ kind: "id", value: line });
      else if (line.startsWith('"') && line.endsWith('"')) out.push({ kind: "title", value: line.slice(1, -1) });
      else out.push({ kind: "title", value: line });
    }
    return out;
  } catch {
    return [];
  }
}

function matchesTarget(dialog: any, targets: ChatTarget[], myId: string): boolean {
  for (const t of targets) {
    if (t.kind === "me" && dialog.isUser && dialog.entity?.id?.toString() === myId) return true;
    if (t.kind === "id" && dialog.id?.toString() === t.value) return true;
    if (t.kind === "username") {
      const uname = (dialog.entity?.username || "").toLowerCase();
      if (uname && uname === t.value) return true;
    }
    if (t.kind === "title") {
      const title = (dialog.title || dialog.name || "").toString();
      if (title === t.value) return true;
    }
  }
  return false;
}

async function wipeSecrets() {
  const targets = [SESSION_FILE, KEYWORDS_FILE, CHATS_FILE, CHATS_CANDIDATES_FILE, LOG_FILE, path.join(ROOT, ".env")];
  for (const f of targets) {
    try {
      const stat = await fs.stat(f);
      // overwrite with zeroes before unlink
      const zero = Buffer.alloc(Math.min(stat.size, 1024 * 1024), 0);
      const fh = await fs.open(f, "r+");
      let written = 0;
      while (written < stat.size) {
        const chunk = Math.min(zero.length, stat.size - written);
        await fh.write(zero, 0, chunk, written);
        written += chunk;
      }
      await fh.close();
      await fs.unlink(f);
      console.log(`wiped: ${f}`);
    } catch { /* not present */ }
  }
  console.log("Done. Note: filesystem journals on macOS/SSD may still retain traces. For full peace of mind, re-encrypt the disk or use a separate machine.");
}

function sleep(ms: number) { return new Promise((r) => setTimeout(r, ms)); }

/**
 * Extracts every textual surface a Telegram message may carry, lowercased.
 * Covers:
 *   • the message body (already includes media captions in GramJS)
 *   • link-preview cards (msg.media.webpage.{title,description,siteName,url,...})
 *     — critical: forwarded URLs render preview text in the client even when
 *       msg.message is just the bare URL, and that preview is what a human
 *       reading the chat sees
 *   • document file names
 *   • poll question and answers
 *   • forward attribution (fromName, postAuthor)
 *   • percent-decoded URLs (so %D0%9F%D1%83%D1%82%D0%B8%D0%BD = "Путин" hits)
 */
function extractSearchableText(msg: any): string {
  const parts: string[] = [];
  const push = (v: unknown) => { if (typeof v === "string" && v) parts.push(v); };
  const decode = (v: unknown) => {
    if (typeof v !== "string" || !v.includes("%")) return;
    try { parts.push(decodeURIComponent(v)); } catch { /* malformed */ }
  };

  push(msg.message);
  decode(msg.message);

  const media = msg.media;
  if (media) {
    const wp = media.webpage;
    if (wp) {
      push(wp.url); decode(wp.url);
      push(wp.displayUrl); decode(wp.displayUrl);
      push(wp.siteName);
      push(wp.title);
      push(wp.description);
      push(wp.author);
    }
    const doc = media.document;
    if (doc && Array.isArray(doc.attributes)) {
      for (const a of doc.attributes) push(a?.fileName);
    }
    const poll = media.poll;
    if (poll) {
      push(poll.question?.text ?? poll.question);
      if (Array.isArray(poll.answers)) {
        for (const a of poll.answers) push(a?.text?.text ?? a?.text);
      }
    }
  }

  const fwd = msg.fwdFrom;
  if (fwd) {
    push(fwd.fromName);
    push(fwd.postAuthor);
  }

  return parts.join(" ").toLowerCase();
}

function formatDuration(sec: number): string {
  if (!isFinite(sec) || sec < 0) return "?";
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = Math.floor(sec % 60);
  if (h > 0) return `${h}h${m}m`;
  if (m > 0) return `${m}m${s}s`;
  return `${s}s`;
}

main().catch((e) => { console.error(e); process.exit(1); });
