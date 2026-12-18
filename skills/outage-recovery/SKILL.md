---
name: outage-recovery
description: >-
  Use when anyone (owner, chief-of-staff bot, a monitor bot or a status post)
  reports a Grok Bot, Cloud Agents or Origin outage: check every bot's routines
  in the outage window and recover what was missed.
---
# Outage recovery
Helper script: `outage_audit.py` in this skill folder, with a config copied from `outage_audit.example.json` to a local `outage_audit.local.json` (keep it out of git). Tests: `python3 -m unittest discover -s tests` from this folder. Without the script, do step 1 by hand from the logs and routine outputs you can read.

1. **Probe and bound (script).** Run `python3 outage_audit.py --probe`. Exit 4 means the box is still unhealthy: wait about 15 min (a one-off routine or AwaitShell, never a sleep loop) and retry. After 4 tries (~1h), tell the chief of staff 'outage ongoing, will retry' and set a one-off routine to restart this skill in 1h. Once the probe passes, run `python3 outage_audit.py` (add `--since/--until` if the reported time is known; `--json` for parsing). It infers the window from the logs, lists silence gaps and health results, and marks each configured routine output ok, late or missing (exit 0 means all ok, 3 means late or missing).
2. **Audit the rest (read-only, delegate to a background worker).** For every bot in the roster, check the routines the script doesn't cover (those with no box output file): routine results in the bot's chat (ReadTranscript), plus any edits or sends attempted during the window. Merge everything into one table (bot, routine, time, status, evidence, recovery) in the audit folder. Change nothing at this stage.
3. **Recover.** For each row:
   - The next run covers it: skip.
   - Missed or failed and time-sensitive (a daily report, a tonight post, a pending edit): message that bot with priority to rerun its own routine (or retry its edit) under its usual rules, and ask for one line back with the routine name and ran/failed.
   - A box script you own: rerun it, up to 2 tries per approach.
   - Anything that sends, posts, trades, buys or deletes beyond the bot's normal scheduled behavior: hold it and ask the owner via the chief of staff.
   - Not caused by the outage (e.g. a known login gap): note it, no action.
4. **Confirm.** Collect the bots' replies. If a bot hasn't answered within about 1h, check its chat once, then flag it to the chief of staff.
5. **Report once** to whoever reported the outage: the outage window, what was recovered, what's still open, and the table's path. Stay silent while work is in progress.
6. **Learn.** If the owner reports a miss the audit didn't catch, add that output to the script's local config, or add that evidence source to step 2.
