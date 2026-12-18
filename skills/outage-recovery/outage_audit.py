#!/usr/bin/env python3
import argparse, glob, json, os, re, shlex, subprocess, sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT_CONFIG = os.path.join(HERE, "outage_audit.local.json")
ET = ZoneInfo("America/New_York")
WALL_ZONES = frozenset({"ET", "EDT", "EST"})
DEFAULT_UNHEALTHY = re.compile(r"(?i)not-ok|\bDOWN\b|LOGGED_OUT")
MAX_WINDOW = timedelta(days=7)
STAMP_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(\.\d+)?)?(.*)\Z"
)
GLUED_ZONE = re.compile(r"^(Z|[+-]\d{2}:\d{2}|[+-]\d{4}|[+-]\d{2})(?=\s|\Z)")
EPOCH_RE = re.compile(r"\d+(?:\.\d+)?\Z")
WORD_ZONE = re.compile(
    r"^\s+(UTC|Z|ET|EDT|EST|[+-]\d{2}:\d{2}|[+-]\d{4}|[+-]\d{2})\b"
)


class AuditError(Exception):
    pass


@dataclass(frozen=True)
class Window:
    since: datetime
    until: datetime
    inferred: bool


@dataclass(frozen=True)
class Signal:
    source: str
    kind: str
    at: datetime


@dataclass(frozen=True)
class Gap:
    path: str
    start: datetime
    end: datetime
    seconds: int


@dataclass(frozen=True)
class HealthResult:
    argv: tuple
    exit_code: object
    timed_out: bool
    unhealthy: bool
    output: str


@dataclass(frozen=True)
class RoutineResult:
    bot: str
    routine: str
    scheduled: datetime
    status: str
    path: object
    mtime: object
    at: object
    kind: str


@dataclass(frozen=True)
class Streak:
    path: str
    first: datetime
    last: datetime
    count: int
    success: object


@dataclass(frozen=True)
class Report:
    window: object
    streaks: tuple
    gaps: tuple
    health: tuple
    routines: tuple


@dataclass(frozen=True)
class Cron:
    minutes: frozenset
    hours: frozenset
    dom: frozenset
    months: frozenset
    dow: frozenset
    dom_any: bool
    dow_any: bool


@dataclass(frozen=True)
class LogSource:
    path: str
    error: object
    success: object


@dataclass(frozen=True)
class HealthCommand:
    argv: tuple
    timeout_seconds: object
    unhealthy: object


@dataclass(frozen=True)
class ExpectedOutput:
    bot: str
    routine: str
    kind: str
    glob: object
    path: object
    pattern: object
    cron: Cron
    grace_minutes: object


@dataclass(frozen=True)
class Config:
    gap_minutes: object
    grace_minutes: object
    health_timeout_seconds: object
    log_sources: tuple
    health_commands: tuple
    expected_outputs: tuple


def object_keys(data, allowed, required, label):
    if not isinstance(data, dict):
        raise AuditError(f"bad {label}")
    for key in data:
        if key not in allowed:
            raise AuditError(f"unknown key {key}")
    for key in sorted(required):
        if key not in data:
            raise AuditError(f"missing {key}")


def positive_number(value, name, allow_zero):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AuditError(f"bad {name}")
    if value != value or value in (float("inf"), float("-inf")):
        raise AuditError(f"bad {name}")
    if allow_zero:
        if value < 0:
            raise AuditError(f"bad {name}")
    elif value <= 0:
        raise AuditError(f"bad {name}")
    return value


def compile_pattern(value, label):
    if not isinstance(value, str):
        raise AuditError(f"bad {label}")
    try:
        return re.compile(value)
    except re.error:
        raise AuditError(f"bad {label}") from None


def need_text(value, name):
    if not isinstance(value, str) or value == "":
        raise AuditError(f"bad {name}")
    return value


def resolve_path(config_dir, raw):
    if os.path.isabs(raw):
        return raw
    return os.path.normpath(os.path.join(config_dir, raw))


def resolve_argv(config_dir, argv):
    head = argv[0]
    if not os.path.isabs(head) and "/" in head:
        head = resolve_path(config_dir, head)
    return (head,) + tuple(argv[1:])


def field_values(part, low, high):
    step = 1
    body = part
    if "/" in part:
        body, step_text = part.split("/", 1)
        if not step_text.isdigit() or int(step_text) < 1:
            raise AuditError("bad cron")
        step = int(step_text)
    if body == "*":
        start, stop = low, high
    else:
        matched = re.fullmatch(r"(\d+)-(\d+)", body)
        if matched:
            start, stop = int(matched.group(1)), int(matched.group(2))
        elif body.isdigit():
            start = stop = int(body)
        else:
            raise AuditError("bad cron")
    if start < low or stop > high or start > stop:
        raise AuditError("bad cron")
    return range(start, stop + 1, step)


def parse_field(token, low, high):
    if token == "":
        raise AuditError("bad cron")
    values = set()
    for part in token.split(","):
        if part == "":
            raise AuditError("bad cron")
        values.update(field_values(part, low, high))
    return frozenset(values), token == "*"


def parse_cron(text):
    if not isinstance(text, str):
        raise AuditError("bad cron")
    fields = text.split()
    if len(fields) != 5:
        raise AuditError("bad cron")
    minutes, _ = parse_field(fields[0], 0, 59)
    hours, _ = parse_field(fields[1], 0, 23)
    dom, dom_any = parse_field(fields[2], 1, 31)
    months, _ = parse_field(fields[3], 1, 12)
    dow, dow_any = parse_field(fields[4], 0, 7)
    dow = frozenset(0 if value == 7 else value for value in dow)
    return Cron(minutes, hours, dom, months, dow, dom_any, dow_any)


def parse_command(item, default_timeout, config_dir):
    timeout = default_timeout
    pattern = DEFAULT_UNHEALTHY
    if isinstance(item, str):
        argv = tuple(shlex.split(item))
    elif isinstance(item, list):
        if not all(isinstance(part, str) for part in item):
            raise AuditError("bad health command")
        argv = tuple(item)
    elif isinstance(item, dict):
        object_keys(
            item,
            {"argv", "timeout_seconds", "unhealthy"},
            {"argv"},
            "health command",
        )
        raw = item["argv"]
        if not isinstance(raw, list) or not all(isinstance(part, str) for part in raw):
            raise AuditError("bad health command")
        argv = tuple(raw)
        if "timeout_seconds" in item:
            timeout = positive_number(item["timeout_seconds"], "timeout_seconds", False)
        if "unhealthy" in item:
            pattern = compile_pattern(item["unhealthy"], "unhealthy")
    else:
        raise AuditError("bad health command")
    if not argv:
        raise AuditError("bad health command")
    return HealthCommand(resolve_argv(config_dir, argv), timeout, pattern)


def load_config(path):
    config_path = os.path.abspath(path)
    try:
        with open(config_path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        raise AuditError("missing config") from None
    except UnicodeDecodeError:
        raise AuditError("bad config") from None
    except OSError:
        raise AuditError("unreadable config") from None
    except json.JSONDecodeError:
        raise AuditError("bad config") from None
    object_keys(
        data,
        {
            "_note", "gap_minutes", "grace_minutes", "health_timeout_seconds",
            "log_sources", "health_commands", "expected_outputs",
        },
        {
            "gap_minutes", "grace_minutes", "health_timeout_seconds",
            "log_sources", "health_commands", "expected_outputs",
        },
        "config",
    )
    if "_note" in data and not isinstance(data["_note"], str):
        raise AuditError("bad config")
    config_dir = os.path.dirname(config_path)
    gap = positive_number(data["gap_minutes"], "gap_minutes", False)
    grace = positive_number(data["grace_minutes"], "grace_minutes", True)
    timeout = positive_number(data["health_timeout_seconds"], "health_timeout_seconds", False)
    if not isinstance(data["log_sources"], list):
        raise AuditError("bad log_sources")
    if not isinstance(data["health_commands"], list):
        raise AuditError("bad health_commands")
    if not isinstance(data["expected_outputs"], list):
        raise AuditError("bad expected_outputs")
    sources = []
    for item in data["log_sources"]:
        object_keys(item, {"path", "error", "success"}, {"path", "error", "success"}, "log source")
        log_path = need_text(item["path"], "log path")
        sources.append(LogSource(
            resolve_path(config_dir, log_path),
            compile_pattern(item["error"], "error"),
            compile_pattern(item["success"], "success"),
        ))
    commands = tuple(parse_command(item, timeout, config_dir) for item in data["health_commands"])
    outputs = []
    for item in data["expected_outputs"]:
        outputs.append(parse_expected(item, grace, config_dir))
    return Config(gap, grace, timeout, tuple(sources), commands, tuple(outputs))


def item_grace(item, grace):
    if "grace_minutes" not in item:
        return grace
    return positive_number(item["grace_minutes"], "grace_minutes", True)


def parse_expected(item, grace, config_dir):
    if not isinstance(item, dict):
        raise AuditError("bad expected output")
    kind = item.get("kind", "mtime")
    if kind not in ("mtime", "log"):
        raise AuditError("bad kind")
    grace = item_grace(item, grace)
    if kind == "mtime":
        object_keys(
            item,
            {"bot", "routine", "kind", "glob", "cron", "grace_minutes"},
            {"bot", "routine", "glob", "cron"},
            "expected output",
        )
        return ExpectedOutput(
            need_text(item["bot"], "bot"),
            need_text(item["routine"], "routine"),
            "mtime",
            resolve_path(config_dir, need_text(item["glob"], "glob")),
            None,
            None,
            parse_cron(item["cron"]),
            grace,
        )
    object_keys(
        item,
        {"bot", "routine", "kind", "path", "pattern", "cron", "grace_minutes"},
        {"bot", "routine", "path", "pattern", "cron"},
        "expected output",
    )
    pattern = compile_pattern(item["pattern"], "pattern")
    if pattern.groups != 1:
        raise AuditError("bad pattern")
    return ExpectedOutput(
        need_text(item["bot"], "bot"),
        need_text(item["routine"], "routine"),
        "log",
        None,
        resolve_path(config_dir, need_text(item["path"], "path")),
        pattern,
        parse_cron(item["cron"]),
        grace,
    )


def offset_delta(text):
    sign = 1 if text[0] == "+" else -1
    body = text[1:]
    if ":" in body:
        hour_text, minute_text = body.split(":", 1)
        hours, minutes = int(hour_text), int(minute_text)
    elif len(body) == 4:
        hours, minutes = int(body[:2]), int(body[2:])
    else:
        hours, minutes = int(body), 0
    if hours > 23 or minutes > 59:
        return None
    return sign * timedelta(hours=hours, minutes=minutes)


def apply_zone(naive, zone):
    if zone is None or zone in WALL_ZONES:
        return naive.replace(tzinfo=ET)
    if zone in ("Z", "UTC"):
        return naive.replace(tzinfo=timezone.utc).astimezone(ET)
    delta = offset_delta(zone)
    if delta is None:
        return None
    return naive.replace(tzinfo=timezone(delta)).astimezone(ET)


def parse_stamp(line):
    matched = STAMP_RE.match(line)
    if not matched:
        return None
    year, month, day, hour, minute, second, frac, rest = matched.groups()
    micro = 0
    if frac:
        micro = int(frac[1:7].ljust(6, "0"))
    try:
        naive = datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second or 0), micro,
        )
    except ValueError:
        return None
    glued = GLUED_ZONE.match(rest)
    if glued:
        zone = glued.group(1)
    else:
        word = WORD_ZONE.match(rest)
        zone = word.group(1) if word else None
    return apply_zone(naive, zone)


def parse_log(path, text, error_re, success_re):
    ticks = []
    signals = []
    for line in text.splitlines():
        at = parse_stamp(line)
        if at is None:
            continue
        ticks.append(at)
        if error_re.search(line):
            signals.append(Signal(path, "error", at))
        elif success_re.search(line):
            signals.append(Signal(path, "success", at))
    return tuple(ticks), tuple(signals)


def read_text(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        raise AuditError(f"missing log {path}") from None
    except OSError:
        raise AuditError(f"unreadable log {path}") from None
    return data.decode("utf-8", errors="replace")


def build_streaks(signals):
    ordered = sorted(signals, key=lambda signal: (signal.at, 0 if signal.kind == "error" else 1))
    streaks = []
    errors = []
    for signal in ordered:
        if signal.kind == "error":
            errors.append(signal)
            continue
        if errors and signal.at > errors[-1].at:
            streaks.append(close_streak(errors, signal.at))
            errors = []
    if errors:
        streaks.append(close_streak(errors, None))
    return streaks


def close_streak(errors, success):
    path = errors[0].source
    return Streak(path, errors[0].at, errors[-1].at, len(errors), success)


def infer_window(streaks):
    if not streaks:
        return None
    streak = max(streaks, key=lambda item: (item.first, item.last, item.path))
    if streak.success is None:
        return None
    return Window(streak.first, streak.success, True)


def streaks_in_window(streaks, window):
    found = [
        streak for streak in streaks
        if streak.last >= window.since and streak.first <= window.until
    ]
    found.sort(key=lambda streak: (streak.first, streak.path, streak.last))
    return tuple(found)


def find_gaps(series, window, gap_minutes):
    limit = gap_minutes * 60
    found = []
    for path, ticks in series:
        for start, end in zip(ticks, ticks[1:]):
            seconds = int(end.timestamp()) - int(start.timestamp())
            if seconds > limit and end > window.since and start < window.until:
                found.append(Gap(path, start, end, seconds))
    found.sort(key=lambda gap: (gap.start, gap.path, gap.end, gap.seconds))
    return tuple(found)


def cron_matches(cron, moment):
    if moment.minute not in cron.minutes or moment.hour not in cron.hours or moment.month not in cron.months:
        return False
    if cron.dom_any and cron.dow_any:
        return True
    dom_ok = moment.day in cron.dom
    dow_ok = (moment.weekday() + 1) % 7 in cron.dow
    if cron.dom_any:
        return dow_ok
    if cron.dow_any:
        return dom_ok
    # Vixie cron treats a restricted day-of-month and day-of-week as OR.
    return dom_ok or dow_ok


def cron_fires(cron, since, until):
    cursor = since.replace(second=0, microsecond=0)
    found = []
    while cursor <= until:
        if cron_matches(cron, cursor):
            found.append(cursor)
        cursor += timedelta(minutes=1)
    return found


def next_fire(cron, scheduled):
    cursor = scheduled + timedelta(minutes=1)
    horizon = scheduled + timedelta(days=8)
    while cursor <= horizon:
        if cron_matches(cron, cursor):
            return cursor
        cursor += timedelta(minutes=1)
    return horizon


def whole(moment):
    return moment.replace(microsecond=0)


def bucket_end(cron, fires, index):
    if index + 1 < len(fires):
        return fires[index + 1]
    return next_fire(cron, fires[index])


def best_sample(samples, scheduled, nxt):
    best = None
    for path, seen_at in samples:
        seen = whole(seen_at)
        if seen < scheduled or seen >= nxt:
            continue
        if best is None or (seen, path) < (best[0], best[1]):
            best = (seen, path)
    return best


def routine_row(spec, scheduled, samples, nxt):
    best = best_sample(samples, scheduled, nxt)
    if best is None:
        return RoutineResult(spec.bot, spec.routine, scheduled, "missing", None, None, None, spec.kind)
    seen, path = best
    deadline = whole(scheduled + timedelta(minutes=spec.grace_minutes))
    status = "ok" if seen <= deadline else "late"
    if spec.kind == "log":
        return RoutineResult(spec.bot, spec.routine, scheduled, status, path, None, seen, spec.kind)
    return RoutineResult(spec.bot, spec.routine, scheduled, status, path, seen, seen, spec.kind)


def routine_results(items, window):
    rows = []
    for spec, samples in items:
        fires = cron_fires(spec.cron, window.since, window.until)
        if spec.kind == "mtime":
            for scheduled in fires[:-1]:
                rows.append(RoutineResult(
                    spec.bot, spec.routine, scheduled, "unknown", None, None, None, spec.kind,
                ))
            fires = fires[-1:]
        for index, scheduled in enumerate(fires):
            rows.append(routine_row(spec, scheduled, samples, bucket_end(spec.cron, fires, index)))
    rows.sort(key=lambda row: (row.scheduled, row.bot, row.routine))
    return tuple(rows)


def parse_epoch(text):
    if EPOCH_RE.fullmatch(text) is None:
        return None
    try:
        seconds = float(text)
    except ValueError:
        return None
    try:
        return datetime.fromtimestamp(seconds, ET)
    except (OverflowError, OSError, ValueError):
        return None


def parse_captured(text):
    raw = text.strip()
    at = parse_stamp(raw)
    if at is not None:
        return at
    return parse_epoch(raw)


def log_hits(path, text, pattern):
    found = []
    for line in text.splitlines():
        matched = pattern.search(line)
        if matched is None:
            continue
        at = parse_captured(matched.group(1))
        if at is None:
            continue
        found.append((path, at))
    return tuple(found)


def output_files(pattern):
    found = []
    for path in glob.glob(pattern):
        if not os.path.isfile(path):
            continue
        try:
            st = os.stat(path)
        except OSError:
            raise AuditError(f"unreadable output {path}") from None
        found.append((path, datetime.fromtimestamp(st.st_mtime, ET)))
    return tuple(found)


def squash(out, err):
    chunks = []
    for chunk in (out, err):
        if not chunk:
            continue
        if isinstance(chunk, bytes):
            chunks.append(chunk.decode("utf-8", errors="replace"))
        else:
            chunks.append(str(chunk))
    text = re.sub(r"\s+", " ", "\n".join(chunks)).strip()
    return text[:500]


def run_command(cmd):
    try:
        proc = subprocess.run(
            cmd.argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            timeout=cmd.timeout_seconds,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        return HealthResult(cmd.argv, None, True, True, squash(exc.stdout, exc.stderr))
    except OSError:
        raise AuditError(f"health command failed to start: {cmd.argv[0]}") from None
    output = squash(proc.stdout, proc.stderr)
    unhealthy = proc.returncode != 0 or cmd.unhealthy.search(output) is not None
    return HealthResult(cmd.argv, proc.returncode, False, unhealthy, output)


def exit_code(report):
    if any(item.unhealthy for item in report.health):
        return 4
    if any(row.status in ("late", "missing") for row in report.routines):
        return 3
    return 0


def iso(moment):
    return moment.isoformat()


def report_payload(report):
    if report.window is None:
        window = None
    else:
        window = {
            "since": iso(report.window.since),
            "until": iso(report.window.until),
            "inferred": report.window.inferred,
        }
    return {
        "window": window,
        "streaks": [
            {
                "path": streak.path,
                "first": iso(streak.first),
                "last": iso(streak.last),
                "count": streak.count,
                "success": None if streak.success is None else iso(streak.success),
            }
            for streak in report.streaks
        ],
        "gaps": [
            {"path": gap.path, "start": iso(gap.start), "end": iso(gap.end), "seconds": gap.seconds}
            for gap in report.gaps
        ],
        "health": [
            {
                "argv": list(item.argv),
                "exit_code": item.exit_code,
                "timed_out": item.timed_out,
                "unhealthy": item.unhealthy,
                "output": item.output,
            }
            for item in report.health
        ],
        "routines": [
            {
                "bot": row.bot,
                "routine": row.routine,
                "scheduled": iso(row.scheduled),
                "status": row.status,
                "path": row.path,
                "mtime": None if row.mtime is None else iso(row.mtime),
                "at": None if row.at is None else iso(row.at),
            }
            for row in report.routines
        ],
    }


def render_json(report):
    return json.dumps(report_payload(report), indent=2) + "\n"


def stamp(moment):
    return moment.strftime("%Y-%m-%d %H:%M:%S ET")


def window_line(window):
    if window is None:
        return "Probe. No window."
    text = f"Window {stamp(window.since)} to {stamp(window.until)}"
    if window.inferred:
        text += ", inferred"
    return text + "."


def evidence(row):
    if row.status == "unknown":
        return "unknown"
    if row.path is None:
        return "no line" if row.kind == "log" else "no file"
    if row.kind == "log":
        return f"{row.path} at {stamp(row.at)}"
    return f"{row.path} mtime {stamp(row.mtime)}"


def render_markdown(report):
    lines = [window_line(report.window), "", "## Error streaks"]
    if report.streaks:
        for streak in report.streaks:
            success = "none" if streak.success is None else stamp(streak.success)
            lines.append(
                f"- {streak.path} first {stamp(streak.first)}, last {stamp(streak.last)}, "
                f"count {streak.count}, success {success}"
            )
    else:
        lines.append("None.")
    lines.extend(["", "## Gaps"])
    if report.gaps:
        for gap in report.gaps:
            lines.append(
                f"- {gap.path} from {stamp(gap.start)} to {stamp(gap.end)}, {gap.seconds // 60} minutes"
            )
    else:
        lines.append("None.")
    lines.extend(["", "## Health"])
    if report.health:
        for item in report.health:
            shown = " ".join(shlex.quote(part) for part in item.argv)
            state = "timeout" if item.timed_out else f"exit {item.exit_code}"
            if item.output:
                lines.append(f"- {shown}, {state}, {item.output}")
            else:
                lines.append(f"- {shown}, {state}")
    else:
        lines.append("None.")
    lines.extend([
        "",
        "| Bot | Routine | Scheduled ET | Status | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ])
    for row in report.routines:
        when = row.scheduled.strftime("%Y-%m-%d %H:%M")
        lines.append(f"| {row.bot} | {row.routine} | {when} | {row.status} | {evidence(row)} |")
    return "\n".join(lines) + "\n"


def parse_cli_time(text, now):
    raw = text.strip()
    clock = re.fullmatch(r"(\d{2}):(\d{2})(?::(\d{2}))?", raw)
    if clock:
        hour, minute = int(clock.group(1)), int(clock.group(2))
        second = int(clock.group(3) or 0)
        if hour > 23 or minute > 59 or second > 59:
            raise AuditError("bad time")
        return now.replace(hour=hour, minute=minute, second=second, microsecond=0)
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        raise AuditError("bad time") from None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=ET)
    return parsed.astimezone(ET)


def check_span(since, until):
    if until <= since:
        raise AuditError("until must be after since")
    if until - since > MAX_WINDOW:
        raise AuditError("window longer than 7 days")


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, message if message.endswith("\n") else message + "\n")


def parse_args(argv):
    parser = QuietParser(prog="outage_audit.py")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--since", default=None)
    parser.add_argument("--until", default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--probe", action="store_true")
    return parser.parse_args(argv)


def run(args):
    if (args.since is None) != (args.until is None):
        raise AuditError("pass both --since and --until, or neither")
    since = until = None
    if args.since is not None:
        now = datetime.now(ET)
        since = parse_cli_time(args.since, now)
        until = parse_cli_time(args.until, now)
        check_span(since, until)
    cfg = load_config(args.config)
    if args.probe:
        health = tuple(run_command(cmd) for cmd in cfg.health_commands)
        return Report(None, (), (), health, ())
    series = []
    signals = []
    for source in cfg.log_sources:
        text = read_text(source.path)
        ticks, found = parse_log(source.path, text, source.error, source.success)
        series.append((source.path, ticks))
        signals.extend(found)
    streaks = build_streaks(signals)
    if since is None:
        window = infer_window(streaks)
        if window is None:
            raise AuditError("could not infer a window")
        check_span(window.since, window.until)
    else:
        window = Window(since, until, False)
    shown = streaks_in_window(streaks, window)
    gaps = find_gaps(tuple(series), window, cfg.gap_minutes)
    paired = []
    for spec in cfg.expected_outputs:
        if spec.kind == "log":
            paired.append((spec, log_hits(spec.path, read_text(spec.path), spec.pattern)))
        else:
            paired.append((spec, output_files(spec.glob)))
    routines = routine_results(tuple(paired), window)
    health = tuple(run_command(cmd) for cmd in cfg.health_commands)
    return Report(window, shown, gaps, health, routines)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        report = run(args)
    except AuditError as exc:
        print(exc, file=sys.stderr)
        return 2
    sys.stdout.write(render_json(report) if args.json else render_markdown(report))
    return exit_code(report)


if __name__ == "__main__":
    sys.exit(main())
