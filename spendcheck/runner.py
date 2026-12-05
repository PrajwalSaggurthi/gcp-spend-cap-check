"""Injectable gcloud CLI runner."""

from __future__ import annotations

import inspect
import json
import os
import subprocess
from typing import Any, Callable


class GcloudError(RuntimeError):
    """Raised when a gcloud CLI command fails, times out, or gcloud is unavailable."""

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        stderr: str = "",
        args: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr
        self.args_list = list(args) if args is not None else []


Runner = Callable[[list[str]], Any]

_AUTH_ERROR_MARKERS = (
    "not currently logged in",
    "no active account",
    "you do not currently have an active account",
    "re-run gcloud auth login",
    "gcloud auth login",
    "refresh token",
    "unauthenticated",
    "invalid_grant",
)


class GcloudRunner:
    """Default gcloud runner using subprocess with a 60s timeout."""

    def __init__(self, gcloud_bin: str = "gcloud", timeout: int = 60) -> None:
        self.gcloud_bin = gcloud_bin
        self.timeout = timeout

    def _run_subprocess(self, cmd: list[str], orig_args: list[str]) -> str:
        env = dict(os.environ)
        env.setdefault("CLOUDSDK_CORE_DISABLE_PROMPTS", "1")
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                stdin=subprocess.DEVNULL,
                env=env,
                check=False,
            )
        except FileNotFoundError as exc:
            raise GcloudError(
                "gcloud CLI not found. Install Google Cloud SDK and run `gcloud auth login`.",
                args=orig_args,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise GcloudError(
                f"gcloud command timed out after {self.timeout}s: {' '.join(orig_args)}",
                args=orig_args,
            ) from exc

        if proc.returncode != 0:
            stderr_clean = (proc.stderr or "").strip()
            lower_err = stderr_clean.lower()
            if any(marker in lower_err for marker in _AUTH_ERROR_MARKERS):
                raise GcloudError(
                    "gcloud is not logged in or credentials expired. "
                    f"Run `gcloud auth login`. Details: {stderr_clean}",
                    returncode=proc.returncode,
                    stderr=stderr_clean,
                    args=orig_args,
                )
            raise GcloudError(
                f"gcloud command failed ({' '.join(orig_args)}): {stderr_clean or f'exit {proc.returncode}'}",
                returncode=proc.returncode,
                stderr=stderr_clean,
                args=orig_args,
            )
        return proc.stdout

    def __call__(self, args: list[str]) -> Any:
        cmd = [self.gcloud_bin, *args]
        if not any(arg == "--format" or arg.startswith("--format=") for arg in args):
            cmd.append("--format=json")
        stdout = self._run_subprocess(cmd, args)
        text = stdout.strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise GcloudError(
                f"Failed to parse JSON output from gcloud {' '.join(args)}: {exc}",
                args=args,
            ) from exc

    def run_raw(self, args: list[str]) -> str:
        """Execute gcloud without --format=json and return stripped text output."""
        cmd = [self.gcloud_bin, *args]
        return self._run_subprocess(cmd, args).strip()


def get_access_token(runner: Runner) -> str:
    """Obtain an OAuth2 access token via `gcloud auth print-access-token` in raw text mode."""
    args = ["auth", "print-access-token"]
    if hasattr(runner, "run_raw"):
        result = runner.run_raw(args)  # type: ignore[attr-defined]
    else:
        sig = inspect.signature(runner)
        if "raw" in sig.parameters:
            result = runner(args, raw=True)  # type: ignore[call-arg]
        else:
            result = runner(args)

    if isinstance(result, dict):
        token = str(result.get("token") or "").strip()
    elif isinstance(result, str):
        token = result.strip()
    else:
        token = ""

    if not token:
        raise GcloudError(
            "gcloud returned an empty access token. Run `gcloud auth login` and retry.",
            args=args,
        )
    return token
