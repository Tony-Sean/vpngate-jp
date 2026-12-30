"""Regression tests using disposable local Git repositories; no network."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("publish_updates.sh")
JP = ("japan.yaml", "history.json", "pool.json")
KR = ("korea.yaml", "history-kr.json", "pool-kr.json")


def git(path, *args):
    return subprocess.run(["git", "-C", str(path), *args],
                          check=True, text=True, capture_output=True).stdout.strip()


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.remote = root / "remote.git"
        self.writer = root / "writer"
        self.job = root / "job"
        git(root, "init", "--bare", "--initial-branch=main", str(self.remote))
        git(root, "clone", str(self.remote), str(self.writer))
        git(self.writer, "config", "user.name", "Test")
        git(self.writer, "config", "user.email", "test@example.invalid")
        for file in JP + KR:
            (self.writer / file).write_text("original\n")
        git(self.writer, "add", ".")
        git(self.writer, "commit", "-m", "Initial")
        git(self.writer, "push", "origin", "main")
        git(root, "clone", str(self.remote), str(self.job))
        self.base = self.head()

    def head(self):
        return git(self.remote, "rev-parse", "main")

    def published(self, path):
        return git(self.remote, "show", "main:" + path)

    def change(self, paths=JP + KR):
        for path in paths:
            (self.job / path).write_text("job update\n")

    def prepare_newer(self):
        (self.writer / "japan.yaml").write_text("newer remote\n")
        git(self.writer, "add", "japan.yaml")
        git(self.writer, "commit", "-m", "Newer remote update")

    def push_newer(self):
        git(self.writer, "push", "origin", "main")

    def run_publish(self, jp="success", kr="success"):
        return subprocess.run(["bash", str(SCRIPT)], cwd=self.job, text=True,
                              capture_output=True,
                              env={**os.environ, "JP_OUTCOME": jp, "KR_OUTCOME": kr})

    def hook(self, commands):
        path = self.job / ".git/hooks/pre-push"
        path.write_text("#!/bin/sh\nset -e\n" + commands + "\n")
        path.chmod(0o755)

    def test_both_countries_publish(self):
        self.change()
        result = self.run_publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Published", result.stdout)
        self.assertNotEqual(self.head(), self.base)
        for path in JP + KR:
            self.assertEqual(self.published(path), "job update")

    def test_partial_country_failure_keeps_previous_country(self):
        self.change()
        result = self.run_publish(kr="failure")
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in JP:
            self.assertEqual(self.published(path), "job update")
        for path in KR:
            self.assertEqual(self.published(path), "original")

    def test_no_changes(self):
        result = self.run_publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No changes", result.stdout)
        self.assertEqual(self.head(), self.base)

    def test_stale_checkout_is_not_published(self):
        self.change()
        self.prepare_newer()
        self.push_newer()
        newer = self.head()
        result = self.run_publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("stale results discarded", result.stdout)
        self.assertEqual(self.head(), newer)
        self.assertEqual(self.published("japan.yaml"), "newer remote")
        self.assertEqual(self.published("korea.yaml"), "original")

    def test_race_during_push_is_not_published(self):
        self.change()
        self.prepare_newer()
        self.hook("git -C " + shlex.quote(str(self.writer)) + " push origin main")
        result = self.run_publish()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Main advanced during push", result.stdout)
        self.assertEqual(self.published("japan.yaml"), "newer remote")
        self.assertEqual(self.published("korea.yaml"), "original")

    def test_real_push_failure_is_not_hidden(self):
        self.change()
        self.hook("exit 1")
        result = self.run_publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("push failed without a concurrent", result.stdout)
        self.assertEqual(self.head(), self.base)

    def test_unreachable_remote_fails(self):
        self.change()
        git(self.job, "remote", "set-url", "origin", str(self.remote) + ".missing")
        result = self.run_publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.head(), self.base)


if __name__ == "__main__":
    unittest.main(verbosity=2)
