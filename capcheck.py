#!/usr/bin/env python3
"""capcheck: free, read-only spend-cap check for ONE Google Cloud project.

Checks whether Gemini API, Vertex AI, Cloud Run and Cloud Run functions have a
native spend cap, whether other billable services have an alert budget, whether
API keys are unrestricted, and whether Cloud Run services have no max instances.
Uses your existing `gcloud` login. Makes no changes.
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional, Sequence

from spendcheck.audit import AuditResult, audit_projects, is_valid_project_ref
from spendcheck.runner import GcloudError, GcloudRunner, Runner

FULL_KIT_URL = "https://saggurthi4.gumroad.com/l/gcp-spend-cap-kit"


def _safe(value: object) -> str:
    """Escape control characters so names from the billing account can't drive the terminal."""
    text = "" if value is None else str(value)
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def format_report(result: AuditResult) -> str:
    lines: list[str] = []
    for proj in result.projects:
        if not proj.billing_enabled:
            lines.append(f"[{_safe(proj.project_id)}] billing is off: nothing can be charged, nothing to check.")
            continue
        lines.append(f"[{_safe(proj.project_id)}] billing account {_safe(proj.billing_account_id)}")
        for note in proj.notes:
            lines.append(f"  note: {_safe(note)}")
        if not proj.findings:
            lines.append("  No findings.")
        for f in proj.findings:
            lines.append(f"  - [{f.severity.upper()}] {f.id}: {_safe(f.message)}")
            if f.fix and f.fix != "No action needed.":
                lines.append(f"      fix: {_safe(f.fix)}")
    counts = result.severity_counts()
    lines.append("")
    lines.append(
        f"Summary: high={counts['high']}, medium={counts['medium']}, "
        f"low={counts['low']}, info={counts['info']}"
    )
    lines.append("")
    lines.append(
        "Full kit (every project at once, generates and safely applies the missing caps, "
        f"lifts enforced caps, JSON/Markdown reports, runbook): {FULL_KIT_URL}"
    )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None, runner: Optional[Runner] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="capcheck",
        description="Read-only spend-cap check for one Google Cloud project.",
    )
    parser.add_argument("--project", required=True, help="Google Cloud project ID or number.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    project = args.project.strip()
    if not is_valid_project_ref(project):
        print(f"error: not a valid Google Cloud project ID or number: {project!r}", file=sys.stderr)
        return 2
    try:
        result = audit_projects(runner if runner is not None else GcloudRunner(), projects=[project])
    except GcloudError as exc:
        print(f"error: {_safe(exc)}", file=sys.stderr)
        return 2
    print(format_report(result))
    return 1 if result.has_high_findings else 0


if __name__ == "__main__":
    sys.exit(main())
