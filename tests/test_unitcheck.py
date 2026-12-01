import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unitcheck

GOOD = """[Unit]
Description=x
After=network-online.target
Wants=network-online.target
[Service]
User=svc
ExecStart=/usr/bin/true
Restart=on-failure
[Install]
WantedBy=multi-user.target
"""


def rules(text, name="a.service"):
    return {f["rule"] for f in unitcheck.lint_text(text, name)["findings"]}


class TestParse(unittest.TestCase):
    def test_comments_continuations_and_sections(self):
        sections, items = unitcheck.parse_unit("# c\n[Service]\nExecStart=/bin/a \\\n  --x\n; semi\nUser=u\n")
        self.assertEqual(sections["Service"]["ExecStart"][0][0], "/bin/a --x")
        self.assertEqual(sections["Service"]["User"][0][1], 6)

    def test_assignment_outside_section(self):
        self.assertIn("assignment-outside-section", rules("ExecStart=/bin/a\n[Service]\n"))


class TestLint(unittest.TestCase):
    def test_clean_unit_has_no_findings(self):
        self.assertEqual(unitcheck.lint_text(GOOD)["findings"], [])

    def test_typo_gets_suggestion(self):
        text = GOOD.replace("Restart=on-failure", "Restart=on-failure\nRestartSecs=5")
        f = [x for x in unitcheck.lint_text(text)["findings"] if x["rule"] == "unknown-directive"][0]
        self.assertIn("RestartSec", f["fix"])

    def test_wrong_section(self):
        text = GOOD.replace("[Install]", "After=x\n[Install]")  # After belongs in [Unit]
        self.assertIn("wrong-section", rules(text))

    def test_wrong_case(self):
        self.assertIn("wrong-case", rules(GOOD.replace("ExecStart", "execstart")))

    def test_relative_exec_and_shell_syntax(self):
        self.assertIn("relative-exec", rules(GOOD.replace("/usr/bin/true", "node app.js")))
        self.assertIn("shell-syntax", rules(GOOD.replace("/usr/bin/true", "/usr/bin/a | /usr/bin/b")))

    def test_missing_execstart_ok_for_oneshot_only(self):
        t = GOOD.replace("ExecStart=/usr/bin/true\n", "")
        self.assertIn("no-execstart", rules(t))
        self.assertNotIn("no-execstart", rules(t.replace("[Service]", "[Service]\nType=oneshot")))

    def test_no_restart_and_root(self):
        t = GOOD.replace("Restart=on-failure\n", "").replace("User=svc\n", "")
        self.assertTrue({"no-restart", "runs-as-root"} <= rules(t))

    def test_secret_in_environment(self):
        self.assertIn("secret-in-unit", rules(GOOD.replace("[Install]", "Environment=API_TOKEN=abc\n[Install]")))
        self.assertNotIn("secret-in-unit", rules(GOOD.replace("[Install]", "Environment=LOG_LEVEL=debug\n[Install]")))

    def test_deprecated(self):
        self.assertIn("deprecated", rules(GOOD.replace("[Install]", "MemoryLimit=1G\n[Install]")))

    def test_startlimit_in_service_is_flagged(self):
        self.assertIn("wrong-section", rules(GOOD.replace("[Install]", "StartLimitBurst=3\n[Install]")))

    def test_network_online_needs_wants(self):
        self.assertIn("network-online-no-wants", rules(GOOD.replace("Wants=network-online.target\n", "")))

    def test_bad_time_value(self):
        self.assertIn("bad-time-value", rules(GOOD.replace("[Install]", "RestartSec=soon\n[Install]")))

    def test_unknown_section_suggestion(self):
        f = [x for x in unitcheck.lint_text(GOOD.replace("[Install]", "[Instal]"))["findings"] if x["rule"] == "unknown-section"]
        self.assertEqual(len(f), 1)

    def test_timer_unit_skips_service_rules(self):
        r = unitcheck.lint_text("[Unit]\nDescription=t\n[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n", "a.timer")
        self.assertEqual(r["findings"], [])
        self.assertIsNone(r["score"])


class TestHardening(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertEqual(sum(w for _, _, w, _ in unitcheck.HARDENING), 100)

    def test_bare_service_scores_low_hardened_scores_full(self):
        bare = unitcheck.lint_text(GOOD)
        self.assertLess(bare["score"], 20)
        full = GOOD.replace("[Install]", "\n".join([
            "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
            "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
            "ProtectClock=yes", "ProtectHostname=yes", "RestrictAddressFamilies=AF_UNIX", "RestrictNamespaces=yes",
            "RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
            "SystemCallFilter=@system-service", "SystemCallArchitectures=native", "CapabilityBoundingSet=",
            "UMask=0077", "ProtectProc=invisible", "[Install]"]))
        r = unitcheck.lint_text(full)
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["grade"], "A")
        self.assertEqual(r["missing"], [])

    def test_dynamic_user_counts_and_root_does_not(self):
        base = GOOD.replace("User=svc\n", "")
        self.assertNotIn("UserOrDynamic", [m["directive"] for m in unitcheck.lint_text(base.replace("[Install]", "DynamicUser=yes\n[Install]"))["missing"]])
        root = GOOD.replace("User=svc", "User=root")
        self.assertIn("UserOrDynamic", [m["directive"] for m in unitcheck.lint_text(root)["missing"]])

    def test_missing_sorted_by_weight(self):
        w = [m["weight"] for m in unitcheck.lint_text(GOOD)["missing"]]
        self.assertEqual(w, sorted(w, reverse=True))


class TestCli(unittest.TestCase):
    def write(self, text, name="t.service"):
        d = tempfile.mkdtemp()
        p = os.path.join(d, name)
        with open(p, "w") as fh:
            fh.write(text)
        return d, p

    def run_cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = unitcheck.main(argv)
        return rc, buf.getvalue()

    def test_exit_codes(self):
        _, good = self.write(GOOD)
        _, bad = self.write(GOOD.replace("/usr/bin/true", "node x"))
        self.assertEqual(self.run_cli(["--no-color", good])[0], 0)
        self.assertEqual(self.run_cli(["--no-color", bad])[0], 1)
        self.assertEqual(self.run_cli(["--no-color", "--min-score", "50", good])[0], 1)
        self.assertEqual(self.run_cli(["--no-color", "--fail-on", "warn", good])[0], 0)
        self.assertEqual(unitcheck.main(["/nonexistent/x.service"]), 2)

    def test_min_score_range(self):
        _, good = self.write(GOOD)
        for bad in ("--min-score=-1", "--min-score=101"):
            self.assertEqual(self.run_cli(["--no-color", bad, good])[0], 2)
        self.assertEqual(self.run_cli(["--no-color", "--min-score", "0", good])[0], 0)
        self.assertEqual(self.run_cli(["--no-color", "--min-score", "100", good])[0], 1)

    def test_json_is_always_a_list(self):
        _, good = self.write(GOOD)
        rc, out = self.run_cli(["--json", good])
        self.assertIsInstance(json.loads(out), list)

    def test_directory_scan_and_json(self):
        d, _ = self.write(GOOD)
        with open(os.path.join(d, "b.timer"), "w") as fh:
            fh.write("[Timer]\nOnCalendar=daily\n")
        with open(os.path.join(d, "README.txt"), "w") as fh:
            fh.write("ignored")
        rc, out = self.run_cli(["--json", d])
        names = sorted(os.path.basename(r["file"]) for r in json.loads(out))
        self.assertEqual(names, ["b.timer", "t.service"])

    def test_render_has_fix_block(self):
        _, p = self.write(GOOD)
        rc, out = self.run_cli(["--no-color", p])
        self.assertIn("add to [Service]", out)
        self.assertIn("hardening", out)
        rc, out = self.run_cli(["--no-color", "--no-fix", p])
        self.assertNotIn("add to [Service]", out)


if __name__ == "__main__":
    unittest.main()
