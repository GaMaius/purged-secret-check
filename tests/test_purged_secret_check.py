import io
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import purged_secret_check as psc

A, B, C = "a" * 40, "b" * 40, "c" * 40


def commit(sha, path="config.py"):
    return {"type": "commit", "details": {"commit_sha": sha, "path": path}}


class FakeApi:
    def __init__(self, locations, compare=None):
        self.locations = locations
        self.compare = compare or {}
        self.calls = []

    def __call__(self, path, paginate=False):
        self.calls.append(path)
        if "/compare/" in path:
            sha = path.split("...")[1].split("?")[0]
            result = self.compare[sha]
            if isinstance(result, Exception):
                raise result
            return {"status": result}
        if "/locations" in path:
            return self.locations
        if "/alerts" in path:
            return [{"number": 7, "secret_type": "demo_key", "state": "resolved"}]
        return {"default_branch": "main"}


class ClassifyTest(unittest.TestCase):
    def check(self, code, compare):
        api = FakeApi([], {A: compare})
        return psc.classify("o/r", "main", A, api, lambda url: code)

    def test_commit_on_default_branch(self):
        self.assertEqual(self.check(200, "behind"), psc.IN_HISTORY)
        self.assertEqual(self.check(200, "identical"), psc.IN_HISTORY)

    def test_commit_left_behind_by_a_force_push(self):
        self.assertEqual(self.check(200, "diverged"), psc.DANGLING)

    def test_unrelated_history_is_dangling(self):
        error = psc.GitHubError("Not Found", not_found=True)
        self.assertEqual(self.check(200, error), psc.DANGLING)

    def test_other_api_errors_are_not_swallowed(self):
        with self.assertRaises(psc.GitHubError):
            self.check(200, psc.GitHubError("rate limited"))

    def test_purged_commit(self):
        self.assertEqual(self.check(404, None), psc.NOT_PUBLIC)

    def test_rate_limit_or_outage_is_never_reported_as_safe(self):
        for code in (429, 500, None):
            self.assertEqual(self.check(code, None), psc.UNKNOWN)


class ScanTest(unittest.TestCase):
    def test_each_commit_is_requested_once_and_other_locations_are_counted(self):
        api = FakeApi(
            [commit(A), commit(A, "b.py"), commit(B), {"type": "issue_body", "details": {}}],
            {A: "diverged"},
        )
        urls = []

        def status_of(url):
            urls.append(url)
            return 200 if A in url else 404

        findings, skipped = psc.scan("o/r", api, status_of, delay=0)
        self.assertEqual(len(urls), 2)
        self.assertEqual(skipped, 1)
        self.assertEqual(
            [f.status for f in findings], [psc.DANGLING, psc.DANGLING, psc.NOT_PUBLIC]
        )

    def test_secret_values_are_not_requested(self):
        api = FakeApi([])
        psc.scan("o/r", api, lambda url: 404, delay=0)
        alert_calls = [c for c in api.calls if "/alerts?" in c]
        self.assertTrue(alert_calls)
        self.assertTrue(all("hide_secret=true" in c for c in alert_calls))

    def test_malformed_sha_is_rejected(self):
        with self.assertRaises(psc.GitHubError):
            psc.scan("o/r", FakeApi([commit("../../x")]), lambda url: 200, delay=0)


class OutputTest(unittest.TestCase):
    def finding(self, status, path="p"):
        return psc.Finding(1, "demo_key", "open", C, path, status)

    def test_exit_codes(self):
        self.assertEqual(psc.exit_code([]), 0)
        self.assertEqual(psc.exit_code([self.finding(psc.NOT_PUBLIC)]), 0)
        self.assertEqual(psc.exit_code([self.finding(psc.UNKNOWN)]), 2)
        self.assertEqual(
            psc.exit_code([self.finding(psc.UNKNOWN), self.finding(psc.DANGLING)]), 1
        )

    def test_terminal_escapes_in_paths_are_neutralised(self):
        self.assertNotIn("\x1b", psc.render([self.finding(psc.DANGLING, "\x1b[2Jx")], 0))

    def test_bad_repo_argument_never_reaches_the_api(self):
        with mock.patch.object(subprocess, "run") as run, redirect_stderr(io.StringIO()):
            for repo in ("norepo", "-x/y", "o/r?x=1", "o/r/../z"):
                with self.assertRaises(SystemExit):
                    psc.main([repo])
        run.assert_not_called()

    def test_api_failure_exits_2(self):
        failed = subprocess.CompletedProcess([], 1, stdout="body", stderr="gh: HTTP 403")
        with mock.patch.object(subprocess, "run", return_value=failed):
            err = io.StringIO()
            with redirect_stderr(err), redirect_stdout(io.StringIO()):
                self.assertEqual(psc.main(["o/r"]), 2)
        self.assertNotIn("body", err.getvalue())


if __name__ == "__main__":
    unittest.main()
