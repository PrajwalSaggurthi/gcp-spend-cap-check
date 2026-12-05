import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import capcheck as cli  # noqa: E402  (capcheck.py, the CLI)
from spendcheck.runner import GcloudError  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"


def load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


class FakeRunner:
    def __init__(self, responses):
        self.responses, self.calls = responses, []

    def __call__(self, args):
        self.calls.append(list(args))
        if tuple(args) not in self.responses:
            raise GcloudError("unexpected: " + " ".join(args))
        return self.responses[tuple(args)]


def alpha_responses():
    return {
        ("projects", "describe", "proj-alpha"): {"projectId": "proj-alpha", "projectNumber": "111111111111"},
        ("billing", "projects", "describe", "proj-alpha"): load("billing_project_alpha.json"),
        ("services", "list", "--enabled", "--project", "proj-alpha"): load("services_alpha.json"),
        ("billing", "budgets", "list", "--billing-account=012345-6789AB-CDEF01"): load("budgets_list.json"),
        ("services", "api-keys", "list", "--project", "proj-alpha"): load("api_keys_alpha.json"),
        ("run", "services", "list", "--project", "proj-alpha"): load("run_services_alpha.json"),
    }


class CapcheckTests(unittest.TestCase):
    def run_cli(self, argv, runner):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(argv, runner=runner)
        return code, buf.getvalue()

    def test_missing_gemini_cap_is_high_and_exit_1(self):
        code, out = self.run_cli(["--project", "proj-alpha"], FakeRunner(alpha_responses()))
        self.assertEqual(code, 1)
        self.assertIn("[HIGH] CAP_MISSING", out)
        self.assertIn("generativelanguage.googleapis.com", out)
        self.assertIn("CAP_PRESENT", out)  # Cloud Run cap matched by project number
        self.assertIn(cli.FULL_KIT_URL, out)
        self.assertNotIn("capguard.py", out)

    def test_flag_like_project_rejected_before_gcloud(self):
        runner = FakeRunner({})
        code, _ = self.run_cli(["--project=--impersonate-service-account=x@y.iam.gserviceaccount.com"], runner)
        self.assertEqual(code, 2)
        self.assertEqual(runner.calls, [])

    def test_control_characters_escaped(self):
        self.assertEqual(cli._safe("a\x1b[2Jb"), "a\\x1b[2Jb")

    def test_api_key_strings_never_printed(self):
        keys = load("api_keys_alpha.json")
        secrets = [k.get("keyString") for k in keys if isinstance(k, dict) and k.get("keyString")]
        _, out = self.run_cli(["--project", "proj-alpha"], FakeRunner(alpha_responses()))
        for secret in secrets:
            self.assertNotIn(secret, out)


if __name__ == "__main__":
    unittest.main()
