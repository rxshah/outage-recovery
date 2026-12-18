# Outage recovery

Outage recovery is the skill a Grok Bot loads when the owner, a chief-of-staff bot, a monitor bot, or a status post reports a Grok Bot, Cloud Agents, or Origin outage. It bounds the outage window, checks every bot's routines in that window, and recovers what was missed.

## Install

### As a plugin

1. Install this plugin from the repo's marketplace listing. The add link goes here once Cursor lists it.

### By hand

1. Copy `skills/outage-recovery` into the agent's skills folder. Keep `outage_audit.py`, `outage_audit.example.json`, and `tests/` next to `SKILL.md`. Copy `outage_audit.example.json` to `outage_audit.local.json` and list your own log sources, health commands, and expected routine outputs. Run the tests with `python3 -m unittest discover -s tests` from the skill folder.

## What it does

The helper script probes whether the box is healthy, infers the outage window from the logs, and marks each configured routine output ok, late, or missing. The skill then audits the routines the script does not cover, read-only, and merges one table.

Recovery follows the table: skip what the next run covers, ask the owning bot to rerun a time-sensitive miss, and hold anything that sends, posts, trades, buys, or deletes beyond normal scheduled behavior for the owner's OK. It reports once, to whoever reported the outage, and stays silent while work is in progress.

The script reads times with no zone as US Eastern (ET). Adjust that if your logs use another zone.


## Contributing

Changes go through pull requests and are reviewed automatically before merge.
## License

MIT. See LICENSE.
