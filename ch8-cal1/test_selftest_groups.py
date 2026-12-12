import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import selftest_groups

SCRIPT = Path(__file__).with_name("selftest_groups.py")
PASSING = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        pass\n"


class SelfTestGroupTests(unittest.TestCase):
    """The pins-step split on a synthetic suite: disjoint module groups whose union is discovery at every scale."""

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.directory)
        shutil.copy(SCRIPT, self.directory / SCRIPT.name)
        for modules in selftest_groups.GROUPS.values():
            for module in modules:
                (self.directory / f"{module}.py").write_text(PASSING)
        self.records = self.directory / "records"
        self.records.mkdir()

    def call(self, *argv):
        return subprocess.run([sys.executable, "-B", SCRIPT.name, *argv], cwd=self.directory,
                              capture_output=True, text=True, timeout=60)

    def run_scale(self, scale):
        return [self.call("run", group, scale, str(self.records)).returncode for group in selftest_groups.GROUPS]

    def test_groups_are_disjoint_and_name_every_suite_module(self):
        named = [module for modules in selftest_groups.GROUPS.values() for module in modules]
        self.assertEqual(len(named), len(set(named)))
        here = Path(__file__).parent
        self.assertEqual(sorted(named), sorted(path.stem for path in here.glob("test*.py")))
        self.assertEqual(selftest_groups.SCALES, ("native", "1", "5", "60"))

    def test_both_groups_and_their_union_pass_on_the_native_and_a_shifted_scale(self):
        for scale in ("native", "60"):
            with self.subTest(scale=scale):
                self.assertEqual(self.run_scale(scale), [0, 0])
                checked = self.call("union", scale, str(self.records))
                self.assertEqual(checked.returncode, 0, checked.stderr)
                count = len(selftest_groups.GROUPS["1"]) + len(selftest_groups.GROUPS["2"])
                self.assertIn(f"= discovery {count}, disjoint", checked.stdout)
        record = json.loads((self.records / "scale-60-group-1.json").read_text())
        self.assertEqual(record["selected"], record["started"])
        self.assertTrue(set(record["selected"]) < set(record["discovered"]))

    def test_shifted_clock_is_installed_before_test_modules_import(self):
        (self.directory / "test_telemetry.py").write_text(
            "import time\nimport unittest\n\nIMPORTED = time.monotonic()\n\n\n"
            "class T(unittest.TestCase):\n    def test_a(self):\n        self.assertLess(IMPORTED, 70)\n")
        self.assertEqual(self.call("run", "1", "60", str(self.records)).returncode, 0)

    def test_unassigned_or_missing_modules_and_failures_are_rejected(self):
        (self.directory / "test_extra.py").write_text(PASSING)
        rejected = self.call("run", "1", "native", str(self.records))
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("outside both groups: ['test_extra']", rejected.stderr)
        (self.directory / "test_extra.py").unlink()
        (self.directory / "test_fallback_run.py").unlink()
        rejected = self.call("run", "1", "native", str(self.records))
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("missing from discovery: ['test_fallback_run']", rejected.stderr)
        (self.directory / "test_fallback_run.py").write_text(PASSING.replace("pass", "self.fail('synthetic')"))
        self.assertEqual(self.run_scale("5"), [0, 1])
        rejected = self.call("union", "5", str(self.records))
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("group 2 did not start and pass every selected test", rejected.stderr)
        broken = self.directory / "test_supervisor.py"
        broken.write_text("from pathlib import Path\nraise PermissionError(13, 'Permission denied', '/root/x')\n")
        rejected = self.call("run", "1", "1", str(self.records))
        self.assertEqual(rejected.returncode, 2)
        message = ("test modules failed to import: test_supervisor: "
                   "PermissionError: [Errno 13] Permission denied: '/root/x'")
        self.assertIn(message, rejected.stderr)
        self.assertNotIn("unittest.loader", rejected.stderr)
        self.assertEqual((self.records / "scale-1-group-1.diagnostic").read_text().strip(), message)

    def test_record_failure_writes_a_named_selftest_error_once(self):
        state = self.directory / "state"
        state.mkdir()
        (self.records / "scale-5-group-2.diagnostic").write_text("group 2 failed tests: ['t.T.test_a']\n")
        env = {"REV2_FALLBACK_STATE": str(state), "PATH": "/usr/bin:/bin"}
        failed = subprocess.run([sys.executable, "-B", SCRIPT.name, "record-failure", "5", str(self.records), "1"],
                                cwd=self.directory, capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(failed.returncode, 1, failed.stderr)
        error = json.loads((state / "error.json").read_text())
        self.assertEqual(error, {"stage": "selftest", "message": "SELFTEST_FAILED at monotonic scale 5, exit 1: "
                                 "group-2: group 2 failed tests: ['t.T.test_a']"})
        again = subprocess.run([sys.executable, "-B", SCRIPT.name, "record-failure", "60", str(self.records), "124"],
                               cwd=self.directory, capture_output=True, text=True, timeout=60, env=env)
        self.assertIn("exit 124: timeout", again.stderr)
        self.assertEqual(json.loads((state / "error.json").read_text()), error)

    def test_union_rejects_missing_foreign_overlapping_or_stale_records(self):
        self.assertEqual(self.run_scale("native"), [0, 0])
        first = self.records / "scale-native-group-1.json"
        second = self.records / "scale-native-group-2.json"
        pristine = first.read_text(), second.read_text()

        def rejected(message):
            checked = self.call("union", "native", str(self.records))
            self.assertEqual(checked.returncode, 2, checked.stdout)
            self.assertIn(message, checked.stderr)
            first.write_text(pristine[0])
            second.write_text(pristine[1])

        second.unlink()
        rejected("unreadable record scale-native-group-2.json")
        record = json.loads(pristine[0])
        first.write_text(json.dumps(record | {"scale": "60"}))
        rejected("group 1 record names another scale or group")
        dropped = record["selected"][1:]
        first.write_text(json.dumps(record | {"selected": dropped, "started": dropped, "tests_run": len(dropped)}))
        rejected("the union of the groups differs from discovery")
        both = sorted(record["selected"] + json.loads(pristine[1])["selected"])
        first.write_text(json.dumps(record | {"selected": both, "started": both, "tests_run": len(both)}))
        rejected("the groups overlap")
        first.write_text(json.dumps(record | {"started": record["started"][1:]}))
        rejected("group 1 did not start and pass every selected test")
        other = json.loads(pristine[1])
        second.write_text(json.dumps(other | {"discovered": sorted([*other["discovered"], "test_extra.T.test_a"])}))
        rejected("the two groups saw different discoveries")
        first.write_text(json.dumps(record | {"discovered": []}))
        rejected("group 1 recorded no sorted discovery")
        rerun = self.call("run", "1", "native", str(self.records))
        self.assertEqual(rerun.returncode, 2)
        self.assertIn("scale-native-group-1.json already exists", rerun.stderr)


if __name__ == "__main__":
    unittest.main()
