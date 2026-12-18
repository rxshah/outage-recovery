#!/usr/bin/env python3
import json, os, shutil, subprocess, sys, tempfile, unittest
from datetime import datetime
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import outage_audit

ET = ZoneInfo("America/New_York")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # skill folder
SCRIPT = os.path.join(ROOT, "outage_audit.py")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "watcher_1028.log")
EXAMPLE = os.path.join(ROOT, "outage_audit.example.json")
ERROR_RE = "Circuit breaker is OPEN|timeout"
SUCCESS_RE = "poll ok"


def invoke(config, *args, cwd):
    proc = subprocess.run(
        [sys.executable, SCRIPT, "--config", config, *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        timeout=30,
    )
    return proc.returncode, proc.stdout, proc.stderr


def write_exe(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    os.chmod(path, 0o755)
    return path


def write_json(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(body, handle)
    return path


def config(log_path, health=None, outputs=None, gap=10, grace=5, timeout=20):
    return {
        "gap_minutes": gap,
        "grace_minutes": grace,
        "health_timeout_seconds": timeout,
        "log_sources": [{"path": log_path, "error": ERROR_RE, "success": SUCCESS_RE}],
        "health_commands": [] if health is None else health,
        "expected_outputs": [] if outputs is None else outputs,
    }


def tree(root):
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames:
            found.append(os.path.join(dirpath, name) + os.sep)
        for name in filenames:
            found.append(os.path.join(dirpath, name))
    return sorted(found)


def at(hour, minute, second=0):
    return datetime(2026, 10, 28, hour, minute, second, tzinfo=ET)


def touch(path, moment):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8"):
        pass
    stamp = moment.timestamp()
    os.utime(path, (stamp, stamp))


def copy_fixture(directory):
    dest = os.path.join(directory, "watcher.log")
    shutil.copy(FIXTURE, dest)
    return dest


def assert_user_error(test, code, out, err):
    test.assertEqual(code, 2)
    test.assertEqual(out, "")
    test.assertNotIn("Traceback", err)
    test.assertEqual(err.count("\n"), 1)
    test.assertTrue(err.strip())


class OutageAuditTests(unittest.TestCase):
    def test_inferred_window_has_one_overlapping_gap(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = copy_fixture(tmp)
            cfg = write_json(tmp, "audit.json", config(log_path))
            code, out, err = invoke(cfg, "--json", cwd=tmp)
        self.assertEqual(err, "")
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("\n"))
        self.assertFalse(out.endswith("\n\n"))
        self.assertIn('\n  "window": {\n    "since": "2026-10-28T17:00:12-04:00"', out)
        report = json.loads(out)
        self.assertEqual(list(report), ["window", "streaks", "gaps", "health", "routines"])
        self.assertEqual(len(report["streaks"]), 1)
        streak = report["streaks"][0]
        self.assertEqual(list(streak), ["path", "first", "last", "count", "success"])
        self.assertEqual(streak["path"], log_path)
        self.assertEqual(streak["first"], "2026-10-28T17:00:12-04:00")
        self.assertEqual(streak["last"], "2026-10-28T17:45:09-04:00")
        self.assertEqual(streak["count"], 24)
        self.assertEqual(streak["success"], "2026-10-28T17:46:01-04:00")
        self.assertNotIn("16:20:00", out)
        self.assertEqual(list(report["window"]), ["since", "until", "inferred"])
        self.assertEqual(report["window"], {
            "since": "2026-10-28T17:00:12-04:00",
            "until": "2026-10-28T17:46:01-04:00",
            "inferred": True,
        })
        self.assertEqual(len(report["gaps"]), 1)
        gap = report["gaps"][0]
        self.assertEqual(list(gap), ["path", "start", "end", "seconds"])
        self.assertEqual(gap["path"], log_path)
        self.assertEqual(gap["start"], "2026-10-28T17:22:34-04:00")
        self.assertEqual(gap["end"], "2026-10-28T17:44:53-04:00")
        self.assertEqual(gap["seconds"], 1339)
        self.assertNotIn("16:30:00", out)
        self.assertNotIn("17:58:00", out)

    def test_gap_threshold_is_strict_and_keeps_the_recovery_span(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = copy_fixture(tmp)
            wide = write_json(tmp, "wide.json", config(log_path, gap=10))
            code, out, err = invoke(
                wide, "--json", "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:40", cwd=tmp,
            )
            self.assertEqual((code, err), (0, ""))
            report = json.loads(out)
            self.assertEqual(report["window"]["since"], "2026-10-28T16:00:00-04:00")
            self.assertEqual(report["window"]["until"], "2026-10-28T18:40:00-04:00")
            self.assertFalse(report["window"]["inferred"])
            self.assertEqual(
                [(gap["seconds"], gap["start"], gap["end"]) for gap in report["gaps"]],
                [
                    (1392, "2026-10-28T16:30:00-04:00", "2026-10-28T16:53:12-04:00"),
                    (1339, "2026-10-28T17:22:34-04:00", "2026-10-28T17:44:53-04:00"),
                    (719, "2026-10-28T17:46:01-04:00", "2026-10-28T17:58:00-04:00"),
                ],
            )
            tighter = write_json(tmp, "tight.json", config(log_path, gap=8))
            code, out, err = invoke(
                tighter, "--json", "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:40", cwd=tmp,
            )
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertEqual(
            [gap["seconds"] for gap in report["gaps"]],
            [1392, 1339, 719, 540],
        )
        self.assertEqual(report["gaps"][-1]["start"], "2026-10-28T17:58:00-04:00")
        self.assertEqual(report["gaps"][-1]["end"], "2026-10-28T18:07:00-04:00")

    def test_inferred_routines_late_missing_and_outside(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = copy_fixture(tmp)
            batch = os.path.join(tmp, "out", "batch-1")
            touch(batch, at(17, 46, 1))
            health = write_exe(tmp, "ok.sh", "#!/bin/sh\necho 'watchers=1 ok'\n")
            body = config(log_path, health=[health], outputs=[
                {
                    "bot": "Example bot",
                    "routine": "daily-batch",
                    "glob": os.path.join(tmp, "out", "batch-*"),
                    "cron": "0 17 * * *",
                },
                {
                    "bot": "Second bot",
                    "routine": "mail-router",
                    "glob": os.path.join(tmp, "missing", "nope-*"),
                    "cron": "30 17 * * *",
                },
                {
                    "bot": "Example bot",
                    "routine": "early",
                    "glob": os.path.join(tmp, "out", "batch-*"),
                    "cron": "0 16 * * *",
                },
            ])
            cfg = write_json(tmp, "audit.json", body)
            code, out, err = invoke(cfg, "--json", cwd=tmp)
            self.assertEqual(err, "")
            self.assertEqual(code, 3)
            report = json.loads(out)
            self.assertEqual(
                [(row["bot"], row["routine"], row["scheduled"], row["status"]) for row in report["routines"]],
                [
                    ("Example bot", "daily-batch", "2026-10-28T17:00:00-04:00", "late"),
                    ("Second bot", "mail-router", "2026-10-28T17:30:00-04:00", "missing"),
                ],
            )
            self.assertEqual(report["routines"][0]["path"], batch)
            self.assertEqual(report["routines"][0]["mtime"], "2026-10-28T17:46:01-04:00")
            self.assertIsNone(report["routines"][1]["path"])
            self.assertIsNone(report["routines"][1]["mtime"])
            self.assertEqual(list(report["routines"][0]), [
                "bot", "routine", "scheduled", "status", "path", "mtime", "at",
            ])
            self.assertEqual(report["routines"][0]["at"], report["routines"][0]["mtime"])
            self.assertEqual(report["health"][0]["exit_code"], 0)
            self.assertEqual(report["health"][0]["output"], "watchers=1 ok")
            self.assertFalse(report["health"][0]["unhealthy"])
            code, out, err = invoke(cfg, cwd=tmp)
        self.assertEqual(code, 3)
        self.assertEqual(err, "")
        self.assertIn("2026-10-28 17:00:12 ET", out)
        self.assertIn("2026-10-28 17:46:01 ET", out)
        self.assertIn("inferred", out)
        self.assertIn("| Bot | Routine | Scheduled ET | Status | Evidence |", out)
        self.assertIn("| --- | --- | --- | --- | --- |", out)
        self.assertRegex(out, r"\blate\b")
        self.assertRegex(out, r"\bmissing\b")
        self.assertIn("no file", out)
        self.assertIn("## Error streaks", out)
        self.assertIn("count 24", out)
        self.assertNotIn("\u2014", out)
        self.assertNotIn("\u2013", out)

    def test_grace_boundary_ok_late_and_too_early(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "watch.log")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 17:00:00 ET poll ok\n2026-10-28 17:00:30 ET poll ok\n")
            health = write_exe(tmp, "ok.sh", "#!/bin/sh\necho 'watchers=1 ok'\n")
            produced = os.path.join(tmp, "out", "batch-1")
            body = config(log_path, health=[health], outputs=[{
                "bot": "Example bot",
                "routine": "daily-batch",
                "glob": os.path.join(tmp, "out", "batch-*"),
                "cron": "0 17 * * *",
            }])
            cfg = write_json(tmp, "audit.json", body)
            args = ("--json", "--since", "2026-10-28T17:00", "--until", "2026-10-28T18:00")

            touch(produced, at(17, 5, 0))
            code, out, err = invoke(cfg, *args, cwd=tmp)
            self.assertEqual((code, err), (0, ""))
            row = json.loads(out)["routines"][0]
            self.assertEqual(row["status"], "ok")
            self.assertEqual(row["mtime"], "2026-10-28T17:05:00-04:00")
            self.assertEqual(len(json.loads(out)["routines"]), 1)

            touch(produced, at(17, 5, 1))
            code, out, err = invoke(cfg, *args, cwd=tmp)
            self.assertEqual(code, 3)
            row = json.loads(out)["routines"][0]
            self.assertEqual(row["status"], "late")
            self.assertEqual(row["mtime"], "2026-10-28T17:05:01-04:00")

            touch(produced, at(16, 59, 59))
            code, out, err = invoke(cfg, *args, cwd=tmp)
            self.assertEqual(code, 3)
            row = json.loads(out)["routines"][0]
            self.assertEqual(row["status"], "missing")
            self.assertIsNone(row["path"])
            self.assertIsNone(row["mtime"])

    def test_unhealthy_output_exits_4_even_when_late(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "watch.log")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 17:00:00 ET poll ok\n")
            health = write_exe(tmp, "down.sh", "#!/bin/sh\necho 'watchers=0 DOWN'\n")
            produced = os.path.join(tmp, "out", "batch-1")
            touch(produced, at(17, 46, 1))
            cfg = write_json(tmp, "audit.json", config(log_path, health=[health], outputs=[{
                "bot": "Example bot",
                "routine": "daily-batch",
                "glob": os.path.join(tmp, "out", "batch-*"),
                "cron": "0 17 * * *",
            }]))
            code, out, err = invoke(
                cfg, "--json", "--since", "2026-10-28T17:00", "--until", "2026-10-28T18:00", cwd=tmp,
            )
        self.assertEqual(err, "")
        self.assertEqual(code, 4)
        report = json.loads(out)
        self.assertEqual(report["health"][0]["exit_code"], 0)
        self.assertEqual(report["health"][0]["output"], "watchers=0 DOWN")
        self.assertTrue(report["health"][0]["unhealthy"])
        self.assertFalse(report["health"][0]["timed_out"])
        self.assertEqual(report["routines"][0]["status"], "late")

    def test_health_timeout_is_unhealthy(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "watch.log")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 17:00:00 ET poll ok\n")
            health = write_exe(tmp, "slow.py", "#!/usr/bin/env python3\nimport time\ntime.sleep(5)\n")
            cfg = write_json(tmp, "audit.json", config(log_path, health=[health], timeout=1))
            code, out, err = invoke(
                cfg, "--json", "--since", "2026-10-28T17:00", "--until", "2026-10-28T18:00", cwd=tmp,
            )
        self.assertEqual(err, "")
        self.assertEqual(code, 4)
        item = json.loads(out)["health"][0]
        self.assertIsNone(item["exit_code"])
        self.assertTrue(item["timed_out"])
        self.assertTrue(item["unhealthy"])

    def test_probe_ignores_missing_log_and_rerun_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            health = write_exe(tmp, "ok.sh", "#!/bin/sh\necho 'watchers=1 ok'\n")
            missing = os.path.join(tmp, "gone.log")
            probe_cfg = write_json(tmp, "probe.json", config(missing, health=[health]))
            before = tree(tmp)
            code, out, err = invoke(probe_cfg, "--json", "--probe", cwd=tmp)
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(tree(tmp), before)
            self.assertFalse(os.path.exists(missing))
            report = json.loads(out)
            self.assertIsNone(report["window"])
            self.assertEqual(report["gaps"], [])
            self.assertEqual(report["routines"], [])
            self.assertEqual(report["health"][0]["output"], "watchers=1 ok")
            self.assertFalse(report["health"][0]["unhealthy"])

            log_path = os.path.join(tmp, "watch.log")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 17:00:12 ET timeout\n2026-10-28 17:46:01 ET poll ok\n")
            full_cfg = write_json(tmp, "full.json", config(log_path, health=[health]))
            before = tree(tmp)
            first = invoke(full_cfg, "--json", cwd=tmp)
            after_first = tree(tmp)
            second = invoke(full_cfg, "--json", cwd=tmp)
            self.assertEqual(after_first, before)
            self.assertEqual(tree(tmp), before)
            self.assertEqual(first[0], second[0])
            self.assertEqual(first[1], second[1])
            self.assertEqual(first[0], 0)
            self.assertEqual(first[2], "")

    def test_user_errors_exit_2_with_empty_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "watch.log")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 17:00:00 ET poll ok\n")
            good = write_json(tmp, "good.json", config(log_path))
            bad_re = config(log_path)
            bad_re["log_sources"][0]["error"] = "["
            bad_re_path = write_json(tmp, "bad-re.json", bad_re)
            unknown = config(log_path)
            unknown["extra"] = 1
            unknown_path = write_json(tmp, "unknown.json", unknown)
            nested = config(log_path)
            nested["log_sources"][0]["extra"] = 1
            nested_path = write_json(tmp, "nested.json", nested)
            missing = write_json(tmp, "missing.json", config(os.path.join(tmp, "nope.log")))

            assert_user_error(self, *invoke(bad_re_path, cwd=tmp))
            assert_user_error(self, *invoke(unknown_path, cwd=tmp))
            assert_user_error(self, *invoke(nested_path, cwd=tmp))
            assert_user_error(self, *invoke(good, "--since", "2026-10-28T16:00", cwd=tmp))
            assert_user_error(
                self, *invoke(good, "--since", "2026-10-28T18:00", "--until", "2026-10-28T16:00", cwd=tmp),
            )
            assert_user_error(
                self,
                *invoke(missing, "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:00", cwd=tmp),
            )

    def test_wednesday_dom_or_dow(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "watch.log")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 12:00:00 ET poll ok\n")
            glob = os.path.join(tmp, "out", "nope-*")
            cfg = write_json(tmp, "audit.json", config(log_path, outputs=[
                {"bot": "Second bot", "routine": "monday", "glob": glob, "cron": "0 17 * * 1"},
                {"bot": "Example bot", "routine": "wednesday", "glob": glob, "cron": "0 17 * * 3"},
                {"bot": "Example bot", "routine": "either", "glob": glob, "cron": "0 17 28 * 1"},
            ]))
            code, out, err = invoke(
                cfg, "--json", "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:00", cwd=tmp,
            )
        self.assertEqual(err, "")
        self.assertEqual(code, 3)
        rows = [
            (row["bot"], row["routine"], row["scheduled"], row["status"])
            for row in json.loads(out)["routines"]
        ]
        self.assertEqual(rows, [
            ("Example bot", "either", "2026-10-28T17:00:00-04:00", "missing"),
            ("Example bot", "wednesday", "2026-10-28T17:00:00-04:00", "missing"),
        ])

    def test_example_config_parses_without_running_health(self):
        cfg = outage_audit.load_config(EXAMPLE)
        self.assertEqual(cfg.gap_minutes, 10)
        self.assertEqual(cfg.grace_minutes, 5)
        self.assertEqual(cfg.health_timeout_seconds, 20)
        source = cfg.log_sources[0]
        self.assertEqual(source.path, "/srv/example-watch/watcher.log")
        self.assertIsNotNone(source.error.search("Circuit breaker is OPEN"))
        self.assertIsNotNone(source.error.search("timeout"))
        self.assertIsNotNone(source.error.search("TimeoutError"))
        self.assertIsNotNone(source.success.search("poll ok"))
        command = cfg.health_commands[0]
        self.assertEqual(command.argv, ("/srv/example-watch/health.sh",))
        self.assertEqual(command.timeout_seconds, 20)
        self.assertIsNotNone(command.unhealthy.search("watchers=0 DOWN"))
        self.assertIsNone(command.unhealthy.search("watchers=1 ok"))
        output = cfg.expected_outputs[0]
        self.assertEqual(output.kind, "mtime")
        self.assertEqual(output.bot, "Example bot")
        self.assertEqual(output.routine, "daily-batch")
        self.assertEqual(output.glob, "/srv/example-bot/out/batch-*")
        self.assertEqual(output.grace_minutes, 5)
        self.assertEqual(output.cron.minutes, frozenset({0}))
        self.assertEqual(output.cron.hours, frozenset({17}))
        self.assertTrue(output.cron.dom_any)
        self.assertTrue(output.cron.dow_any)
        logged = cfg.expected_outputs[1]
        self.assertEqual(logged.kind, "log")
        self.assertEqual(logged.routine, "daily-batch-log")
        self.assertEqual(logged.path, "/srv/example-bot/batch.log")
        self.assertEqual(logged.pattern.groups, 1)
        self.assertEqual(logged.pattern.search("2026-10-28 17:46:01 batch ok").group(1), "2026-10-28 17:46:01")

    def test_utc_log_line_converts_to_eastern(self):
        with tempfile.TemporaryDirectory() as tmp:
            error_log = os.path.join(tmp, "error.log")
            utc_log = os.path.join(tmp, "utc.log")
            with open(error_log, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 17:00:12 ET Circuit breaker is OPEN\n")
            with open(utc_log, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 21:46:01 UTC poll ok\n")
            body = config(error_log)
            body["log_sources"].append({"path": utc_log, "error": ERROR_RE, "success": SUCCESS_RE})
            cfg = write_json(tmp, "audit.json", body)
            code, out, err = invoke(cfg, "--json", cwd=tmp)
        self.assertEqual(err, "")
        self.assertEqual(code, 0)
        window = json.loads(out)["window"]
        self.assertEqual(window["since"], "2026-10-28T17:00:12-04:00")
        self.assertEqual(window["until"], "2026-10-28T17:46:01-04:00")
        self.assertTrue(window["inferred"])

    def test_zone_labels_are_eastern_wall_time(self):
        cases = (
            ("EDT", "2026-10-28", "-04:00"),
            ("EST", "2026-01-15", "-05:00"),
            ("EDT", "2026-01-15", "-05:00"),
        )
        for label, day, offset in cases:
            with self.subTest(label=label, day=day):
                with tempfile.TemporaryDirectory() as tmp:
                    log_path = os.path.join(tmp, "watch.log")
                    with open(log_path, "w", encoding="utf-8") as handle:
                        handle.write(
                            f"{day} 17:00:12 {label} Circuit breaker is OPEN\n"
                            f"{day} 17:46:01 {label} poll ok\n"
                        )
                    cfg = write_json(tmp, "audit.json", config(log_path))
                    code, out, err = invoke(cfg, "--json", cwd=tmp)
                self.assertEqual(err, "")
                self.assertEqual(code, 0)
                window = json.loads(out)["window"]
                self.assertEqual(window["since"], f"{day}T17:00:12{offset}")
                self.assertEqual(window["until"], f"{day}T17:46:01{offset}")

    def test_hhmm_uses_today_in_eastern(self):
        now = datetime.now(ET)
        since = now.replace(hour=0, minute=0, second=0, microsecond=0)
        until = now.replace(hour=23, minute=59, second=0, microsecond=0)
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "watch.log")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 17:00:00 ET poll ok\n")
            cfg = write_json(tmp, "audit.json", config(log_path))
            code, out, err = invoke(cfg, "--json", "--since", "00:00", "--until", "23:59", cwd=tmp)
        self.assertEqual(err, "")
        self.assertEqual(code, 0)
        window = json.loads(out)["window"]
        self.assertEqual(window["since"], since.isoformat())
        self.assertEqual(window["until"], until.isoformat())
        self.assertFalse(window["inferred"])

    def test_explicit_window_prints_every_streak(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = copy_fixture(tmp)
            cfg = write_json(tmp, "audit.json", config(log_path))
            code, out, err = invoke(
                cfg, "--json", "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:40", cwd=tmp,
            )
        self.assertEqual(err, "")
        self.assertEqual(code, 0)
        streaks = json.loads(out)["streaks"]
        self.assertEqual(
            [(row["first"], row["last"], row["count"], row["success"]) for row in streaks],
            [
                (
                    "2026-10-28T16:20:00-04:00",
                    "2026-10-28T16:20:00-04:00",
                    1,
                    "2026-10-28T16:28:00-04:00",
                ),
                (
                    "2026-10-28T17:00:12-04:00",
                    "2026-10-28T17:45:09-04:00",
                    24,
                    "2026-10-28T17:46:01-04:00",
                ),
            ],
        )

    def test_open_streak_has_no_success_and_inference_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "watch.log")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write(
                    "2026-10-28 17:00:00 ET Circuit breaker is OPEN\n"
                    "2026-10-28 17:05:00 ET timeout\n"
                )
            cfg = write_json(tmp, "audit.json", config(log_path))
            code, out, err = invoke(
                cfg, "--json", "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:00", cwd=tmp,
            )
            self.assertEqual(err, "")
            self.assertEqual(code, 0)
            streak = json.loads(out)["streaks"][0]
            self.assertEqual(streak["count"], 2)
            self.assertEqual(streak["first"], "2026-10-28T17:00:00-04:00")
            self.assertEqual(streak["last"], "2026-10-28T17:05:00-04:00")
            self.assertIsNone(streak["success"])
            assert_user_error(self, *invoke(cfg, "--json", cwd=tmp))

    def test_mtime_kind_judges_only_the_latest_fire(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "watch.log")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 12:00:00 ET poll ok\n")
            heart = os.path.join(tmp, "heartbeat")
            touch(heart, at(18, 2, 0))
            body = config(log_path, outputs=[{
                "bot": "Example bot",
                "routine": "heartbeat",
                "kind": "mtime",
                "glob": heart,
                "cron": "0 16-18 * * *",
            }])
            cfg = write_json(tmp, "audit.json", body)
            args = ("--json", "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:40")
            code, out, err = invoke(cfg, *args, cwd=tmp)
            self.assertEqual(err, "")
            self.assertEqual(code, 0)
            rows = json.loads(out)["routines"]
            self.assertEqual(
                [(row["scheduled"], row["status"], row["path"], row["mtime"], row["at"]) for row in rows],
                [
                    ("2026-10-28T16:00:00-04:00", "unknown", None, None, None),
                    ("2026-10-28T17:00:00-04:00", "unknown", None, None, None),
                    (
                        "2026-10-28T18:00:00-04:00",
                        "ok",
                        heart,
                        "2026-10-28T18:02:00-04:00",
                        "2026-10-28T18:02:00-04:00",
                    ),
                ],
            )
            code, text, err = invoke(cfg, "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:40", cwd=tmp)
            self.assertEqual((code, err), (0, ""))
            self.assertIn("| Example bot | heartbeat | 2026-10-28 16:00 | unknown | unknown |", text)
            self.assertIn("| Example bot | heartbeat | 2026-10-28 18:00 | ok |", text)
            self.assertNotIn("no file", text)

            touch(heart, at(18, 10, 0))
            code, out, err = invoke(cfg, *args, cwd=tmp)
            self.assertEqual(code, 3)
            rows = json.loads(out)["routines"]
            self.assertEqual(rows[0]["status"], "unknown")
            self.assertEqual(rows[1]["status"], "unknown")
            self.assertEqual(rows[2]["status"], "late")
            self.assertEqual(rows[2]["mtime"], "2026-10-28T18:10:00-04:00")

            os.remove(heart)
            code, out, err = invoke(cfg, *args, cwd=tmp)
            self.assertEqual(code, 3)
            rows = json.loads(out)["routines"]
            self.assertEqual([row["status"] for row in rows], ["unknown", "unknown", "missing"])
            self.assertIsNone(rows[2]["path"])

    def test_log_kind_checks_every_fire(self):
        with tempfile.TemporaryDirectory() as tmp:
            watch = os.path.join(tmp, "watch.log")
            with open(watch, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 12:00:00 ET poll ok\n")
            batch = os.path.join(tmp, "batch.log")
            with open(batch, "w", encoding="utf-8") as handle:
                handle.write(
                    "2026-10-28 16:02:00 ET batch ok\n"
                    "2026-10-28 17:46:01 ET batch ok\n"
                )
            body = config(watch, outputs=[{
                "bot": "Example bot",
                "routine": "batch",
                "kind": "log",
                "path": batch,
                "pattern": r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ET batch ok",
                "cron": "0 16-18 * * *",
            }])
            cfg = write_json(tmp, "audit.json", body)
            code, out, err = invoke(
                cfg, "--json", "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:40", cwd=tmp,
            )
            self.assertEqual(err, "")
            self.assertEqual(code, 3)
            rows = json.loads(out)["routines"]
            self.assertEqual(
                [(row["scheduled"], row["status"], row["mtime"], row["at"]) for row in rows],
                [
                    ("2026-10-28T16:00:00-04:00", "ok", None, "2026-10-28T16:02:00-04:00"),
                    ("2026-10-28T17:00:00-04:00", "late", None, "2026-10-28T17:46:01-04:00"),
                    ("2026-10-28T18:00:00-04:00", "missing", None, None),
                ],
            )
            self.assertEqual(rows[0]["path"], batch)
            self.assertIsNone(rows[2]["path"])
            code, text, err = invoke(
                cfg, "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:40", cwd=tmp,
            )
            self.assertEqual((code, err), (3, ""))
            self.assertIn(f"{batch} at 2026-10-28 16:02:00 ET", text)
            self.assertIn("| Example bot | batch | 2026-10-28 18:00 | missing | no line |", text)

            bare = config(watch, outputs=[{
                "bot": "Example bot",
                "routine": "batch",
                "kind": "log",
                "path": batch,
                "pattern": "batch ok",
                "cron": "0 17 * * *",
            }])
            bad = write_json(tmp, "bad.json", bare)
            assert_user_error(
                self,
                *invoke(bad, "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:00", cwd=tmp),
            )
            other = config(watch, outputs=[{
                "bot": "Example bot",
                "routine": "batch",
                "kind": "file",
                "glob": batch,
                "cron": "0 17 * * *",
            }])
            assert_user_error(
                self,
                *invoke(
                    write_json(tmp, "kind.json", other),
                    "--since", "2026-10-28T16:00",
                    "--until", "2026-10-28T18:00",
                    cwd=tmp,
                ),
            )

    def test_log_kind_accepts_epoch_seconds(self):
        moment = at(17, 2, 0)
        epoch = str(int(moment.timestamp()))
        with tempfile.TemporaryDirectory() as tmp:
            watch = os.path.join(tmp, "watch.log")
            with open(watch, "w", encoding="utf-8") as handle:
                handle.write("2026-10-28 12:00:00 ET poll ok\n")
            batch = os.path.join(tmp, "batch.log")
            with open(batch, "w", encoding="utf-8") as handle:
                handle.write(f"99999999999999 batch ok\n{epoch} batch ok\n")
            body = config(watch, outputs=[{
                "bot": "Example bot",
                "routine": "batch",
                "kind": "log",
                "path": batch,
                "pattern": r"^(\d+) batch ok",
                "cron": "0 17 * * *",
            }])
            cfg = write_json(tmp, "audit.json", body)
            code, out, err = invoke(
                cfg, "--json", "--since", "2026-10-28T16:00", "--until", "2026-10-28T18:00", cwd=tmp,
            )
        self.assertEqual(err, "")
        self.assertNotIn("Traceback", err)
        self.assertEqual(code, 0)
        row = json.loads(out)["routines"][0]
        self.assertEqual(row["status"], "ok")
        self.assertIsNone(row["mtime"])
        self.assertEqual(row["at"], "2026-10-28T17:02:00-04:00")


if __name__ == "__main__":
    unittest.main()
