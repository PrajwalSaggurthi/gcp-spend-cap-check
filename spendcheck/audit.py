"""Audit Google Cloud projects for spend caps, alert budgets, API keys, and Cloud Run limits."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from spendcheck.facts import (
    AI_API_TARGETS,
    DEFAULT_CLOUD_RUN_MAX_INSTANCES,
    ELIGIBLE_SERVICES,
    KEYS_CONSOLE_URL_TEMPLATE,
    NON_CAPPABLE_BILLABLE_SERVICES,
    RECOMMENDED_CLOUD_RUN_MAX_INSTANCES,
    RUN_REVISION_MAX_SCALE_ANNOTATION,
    RUN_SERVICE_MAX_SCALE_ANNOTATION,
    mask_secret,
)
from spendcheck.runner import GcloudError, Runner


@dataclass
class Finding:
    """Single audit finding for a Google Cloud project."""

    id: str
    severity: str
    project: str
    message: str
    fix: str
    service_api: str | None = None
    budget_name: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.id,
            "severity": self.severity,
            "project": self.project,
            "message": self.message,
            "fix": self.fix,
        }
        if self.service_api:
            data["service_api"] = self.service_api
        if self.budget_name:
            data["budget_name"] = self.budget_name
        return data


@dataclass
class ProjectAudit:
    """Audit outcome for a single project."""

    project_id: str
    project_number: str | None
    billing_enabled: bool
    billing_account_id: str | None
    billing_account_name: str | None
    status: str
    enabled_services: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_id": self.project_id,
            "project_number": self.project_number,
            "billing_enabled": self.billing_enabled,
            "billing_account_id": self.billing_account_id,
            "billing_account_name": self.billing_account_name,
            "status": self.status,
            "enabled_services": list(self.enabled_services),
            "notes": list(self.notes),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class AuditResult:
    """Aggregated audit results across all audited projects."""

    projects: list[ProjectAudit]
    budgets_by_account: dict[str, list[dict[str, Any]]]

    @property
    def findings(self) -> list[Finding]:
        all_findings: list[Finding] = []
        for proj in self.projects:
            all_findings.extend(proj.findings)
        return all_findings

    @property
    def has_high_findings(self) -> bool:
        return any(f.severity == "high" for f in self.findings)

    def severity_counts(self) -> dict[str, int]:
        counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


def extract_service_name(entry: Any) -> str:
    """Extract the API service name from a `gcloud services list` entry."""
    if isinstance(entry, str):
        return entry.rsplit("/", 1)[-1].strip()
    if not isinstance(entry, dict):
        return ""
    config = entry.get("config")
    if isinstance(config, dict) and config.get("name"):
        return str(config["name"]).strip()
    name = entry.get("name")
    if name:
        return str(name).rsplit("/", 1)[-1].strip()
    return ""


def _strip_project_prefix(ref: str) -> str:
    text = str(ref).strip()
    if text.startswith("projects/"):
        return text[len("projects/") :]
    return text


def _budget_project_refs(budget: dict[str, Any]) -> list[str]:
    bf = budget.get("budgetFilter") or {}
    projects = bf.get("projects") or []
    return [_strip_project_prefix(p) for p in projects if p]


def budget_matches_project(
    budget: dict[str, Any],
    project_id: str,
    project_number: str | None,
) -> bool:
    """Return True if a budget explicitly includes the project by ID or number."""
    refs = _budget_project_refs(budget)
    if project_id and project_id in refs:
        return True
    if project_number and str(project_number) in refs:
        return True
    return False


def is_spend_cap_for(
    budget: dict[str, Any],
    project_id: str,
    project_number: str | None,
    service_id: str,
) -> bool:
    """Return True if `budget` is a spend cap covering exactly this project + service."""
    spend_cap = budget.get("spendCap")
    if not isinstance(spend_cap, dict) or not spend_cap:
        return False

    refs = _budget_project_refs(budget)
    if len(refs) != 1:
        return False
    if not budget_matches_project(budget, project_id, project_number):
        return False

    bf = budget.get("budgetFilter") or {}
    services = bf.get("services") or []
    return len(services) == 1 and services[0] == service_id


def is_ordinary_budget_covering_project(
    budget: dict[str, Any],
    project_id: str,
    project_number: str | None,
) -> bool:
    """Return True if `budget` is a non-cap alert budget covering the given project."""
    if budget.get("spendCap"):
        return False

    bf = budget.get("budgetFilter") or {}
    if bf.get("services"):
        # A service-filtered ordinary budget does not cover all non-cappable services.
        return False

    refs = _budget_project_refs(budget)
    if not refs:
        return True
    return budget_matches_project(budget, project_id, project_number)


def format_budget_amount(budget: dict[str, Any]) -> str:
    """Format a budget's configured amount for human-readable output."""
    amount = budget.get("amount") or {}
    specified = amount.get("specifiedAmount")
    if isinstance(specified, dict):
        currency = specified.get("currencyCode") or ""
        units = int(specified.get("units") or 0)
        nanos = int(specified.get("nanos") or 0)
        if nanos:
            frac = f"{nanos:09d}".rstrip("0")
            value = f"{units}.{frac}"
        else:
            value = str(units)
        return f"{value} {currency}".strip()
    if amount.get("lastPeriodAmount") is not None:
        return "lastPeriodAmount"
    return "unknown amount"


def _format_key_label(key: dict[str, Any]) -> str:
    display = str(key.get("displayName") or "").strip()
    name = str(key.get("name") or "").strip()
    uid = name.rsplit("/", 1)[-1] if name else ""
    if display and uid:
        return f"{display} ({uid})"
    if display:
        return display
    if uid:
        return uid
    if key.get("keyString"):
        return f"key {mask_secret(str(key['keyString']))}"
    return "unnamed key"


def audit_api_keys(keys: list[dict[str, Any]], project_id: str) -> list[Finding]:
    """Audit API Keys v2 resources for missing restrictions or exposed AI targets."""
    findings: list[Finding] = []
    console_url = KEYS_CONSOLE_URL_TEMPLATE.format(project=project_id)
    app_restriction_fields = (
        "browserKeyRestrictions",
        "serverKeyRestrictions",
        "androidKeyRestrictions",
        "iosKeyRestrictions",
    )

    for key in keys:
        if not isinstance(key, dict):
            continue
        label = _format_key_label(key)
        restrictions = key.get("restrictions") or {}
        has_app = any(bool(restrictions.get(field)) for field in app_restriction_fields)
        api_targets = restrictions.get("apiTargets") or []
        has_targets = bool(api_targets)

        if not has_app and not has_targets:
            findings.append(
                Finding(
                    id="KEY_UNRESTRICTED",
                    severity="high",
                    project=project_id,
                    message=(
                        f"API key {label} has no restrictions at all and can call any enabled API."
                    ),
                    fix=(
                        "Add application/IP restrictions and apiTargets in Google Cloud Console: "
                        f"{console_url}"
                    ),
                )
            )
            continue

        if has_app and not has_targets:
            findings.append(
                Finding(
                    id="KEY_NO_API_TARGETS",
                    severity="medium",
                    project=project_id,
                    message=(
                        f"API key {label} has client/app restrictions but no apiTargets; "
                        "it can call any enabled API."
                    ),
                    fix=f"Restrict apiTargets to only required APIs: {console_url}",
                )
            )

        targeted_services = {
            str(target.get("service", "")).strip().lower()
            for target in api_targets
            if isinstance(target, dict) and target.get("service")
        }
        ai_hits = sorted(svc for svc in targeted_services if svc in AI_API_TARGETS)
        if ai_hits:
            findings.append(
                Finding(
                    id="KEY_ALLOWS_AI",
                    severity="high",
                    project=project_id,
                    message=(
                        f"API key {label} allows AI APIs ({', '.join(ai_hits)}); "
                        "rotate if it ships in a client."
                    ),
                    fix=(
                        "Move AI calls behind a backend proxy, rotate the key if exposed in a client, "
                        f"and review restrictions: {console_url}"
                    ),
                )
            )

    return findings


def _parse_positive_int(raw: Any) -> int | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        value = int(text)
    except ValueError:
        return None
    return value if value > 0 else None


def audit_cloud_run_services(services: list[dict[str, Any]], project_id: str) -> list[Finding]:
    """Audit Cloud Run services for missing or high maxScale annotations."""
    findings: list[Finding] = []
    for svc in services:
        if not isinstance(svc, dict):
            continue
        metadata = svc.get("metadata") or {}
        svc_name = str(metadata.get("name") or "<unnamed>")
        svc_annotations = metadata.get("annotations") or {}
        rev_annotations = (
            (svc.get("spec") or {})
            .get("template", {})
            .get("metadata", {})
            .get("annotations")
            or {}
        )

        svc_max = _parse_positive_int(svc_annotations.get(RUN_SERVICE_MAX_SCALE_ANNOTATION))
        rev_max = _parse_positive_int(rev_annotations.get(RUN_REVISION_MAX_SCALE_ANNOTATION))
        present = [val for val in (svc_max, rev_max) if val is not None]

        if not present:
            findings.append(
                Finding(
                    id="RUN_NO_MAX",
                    severity="medium",
                    project=project_id,
                    message=(
                        f"Cloud Run service '{svc_name}' has no maxScale annotation "
                        f"(default is {DEFAULT_CLOUD_RUN_MAX_INSTANCES} instances per revision)."
                    ),
                    fix=(
                        f"Set max instances <= {RECOMMENDED_CLOUD_RUN_MAX_INSTANCES}, e.g. "
                        f"`gcloud run services update {svc_name} --project={project_id} "
                        f"--max-instances={RECOMMENDED_CLOUD_RUN_MAX_INSTANCES}`."
                    ),
                )
            )
        else:
            max_configured = max(present)
            if max_configured > RECOMMENDED_CLOUD_RUN_MAX_INSTANCES:
                findings.append(
                    Finding(
                        id="RUN_HIGH_MAX",
                        severity="low",
                        project=project_id,
                        message=(
                            f"Cloud Run service '{svc_name}' has maxScale={max_configured} "
                            f"(> {RECOMMENDED_CLOUD_RUN_MAX_INSTANCES})."
                        ),
                        fix=(
                            f"Consider lowering max instances to <= {RECOMMENDED_CLOUD_RUN_MAX_INSTANCES} "
                            f"unless traffic requires {max_configured}."
                        ),
                    )
                )
    return findings


def list_project_keys(runner: Runner, project_id: str) -> tuple[list[Finding], str | None]:
    """List and audit API keys for a project, returning (findings, error_note)."""
    try:
        raw_keys = runner(["services", "api-keys", "list", "--project", project_id])
    except GcloudError as exc:
        return [], f"could not list keys ({exc})"

    keys_list = raw_keys if isinstance(raw_keys, list) else []
    return audit_api_keys(keys_list, project_id), None


# Project IDs (optionally domain-scoped, e.g. example.com:my-app) or project numbers.
# Rejecting anything else stops a value like "--impersonate-service-account=..." from
# being passed to gcloud as a flag.
_PROJECT_REF_RE = re.compile(r"^(?:[a-z][a-z0-9.-]*:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$|^[0-9]{1,20}$")


def is_valid_project_ref(value: str) -> bool:
    return bool(_PROJECT_REF_RE.match(value))


def _resolve_projects_list(runner: Runner, projects: list[str] | None) -> list[tuple[str, str | None]]:
    if projects is None:
        raw_projects = runner(["projects", "list"])
        if not isinstance(raw_projects, list):
            return []
        resolved: list[tuple[str, str | None]] = []
        for entry in raw_projects:
            if not isinstance(entry, dict):
                continue
            lifecycle = entry.get("lifecycleState")
            if lifecycle and lifecycle != "ACTIVE":
                continue
            pid = str(entry.get("projectId") or "").strip()
            pnum = str(entry.get("projectNumber") or "").strip() or None
            if pid:
                resolved.append((pid, pnum))
        return resolved

    resolved = []
    for raw in projects:
        pid = raw.strip()
        if not pid:
            continue
        if not is_valid_project_ref(pid):
            raise GcloudError(f"Not a valid Google Cloud project ID or number: {pid!r}")
        pnum: str | None = None
        try:
            desc = runner(["projects", "describe", pid])
            if isinstance(desc, dict):
                pid = str(desc.get("projectId") or pid).strip()
                pnum = str(desc.get("projectNumber") or "").strip() or None
        except GcloudError:
            if pid.isdigit():
                pnum = pid
        resolved.append((pid, pnum))
    return resolved


def audit_projects(runner: Runner, projects: list[str] | None = None) -> AuditResult:
    """Audit projects for spend caps, alert budgets, API keys, and Cloud Run limits."""
    project_refs = _resolve_projects_list(runner, projects)
    budgets_cache: dict[str, list[dict[str, Any]]] = {}
    project_audits: list[ProjectAudit] = []

    for project_id, project_number in project_refs:
        billing_info = runner(["billing", "projects", "describe", project_id])
        if not isinstance(billing_info, dict):
            billing_info = {}

        billing_enabled = bool(billing_info.get("billingEnabled"))
        billing_account_name = str(billing_info.get("billingAccountName") or "").strip() or None
        billing_account_id = (
            billing_account_name.rsplit("/", 1)[-1] if billing_account_name else None
        )

        if not billing_enabled or not billing_account_id:
            project_audits.append(
                ProjectAudit(
                    project_id=project_id,
                    project_number=project_number,
                    billing_enabled=False,
                    billing_account_id=billing_account_id,
                    billing_account_name=billing_account_name,
                    status="billing off",
                    notes=["billing off (skipped)"],
                )
            )
            continue

        raw_services = runner(["services", "list", "--enabled", "--project", project_id])
        enabled_services = sorted(
            {
                svc
                for svc in (
                    extract_service_name(item)
                    for item in (raw_services if isinstance(raw_services, list) else [])
                )
                if svc
            }
        )

        if billing_account_id not in budgets_cache:
            raw_budgets = runner(
                ["billing", "budgets", "list", f"--billing-account={billing_account_id}"]
            )
            budgets_cache[billing_account_id] = (
                [b for b in raw_budgets if isinstance(b, dict)]
                if isinstance(raw_budgets, list)
                else []
            )
        budgets = budgets_cache[billing_account_id]

        findings: list[Finding] = []
        notes: list[str] = []

        # 1. Eligible services -> check spend caps
        for svc_api, meta in ELIGIBLE_SERVICES.items():
            if svc_api not in enabled_services:
                continue
            service_id = meta["service_id"]
            display_name = meta["display_name"]
            matching_caps = [
                b for b in budgets if is_spend_cap_for(b, project_id, project_number, service_id)
            ]
            if not matching_caps:
                findings.append(
                    Finding(
                        id="CAP_MISSING",
                        severity="high",
                        project=project_id,
                        service_api=svc_api,
                        message=(
                            f"Eligible service {display_name} ({svc_api}) is enabled "
                            "with no spend cap configured."
                        ),
                        fix=(
                            "Create a spend cap for this service in Billing > Budgets & alerts "
                            "(scope: this project + this service, action: cap spend)."
                        ),
                    )
                )
            else:
                for cap in matching_caps:
                    spend_cap = cap.get("spendCap") or {}
                    state = str(
                        spend_cap.get("outputState")
                        or spend_cap.get("inputState")
                        or "CONFIGURED"
                    )
                    amount_str = format_budget_amount(cap)
                    budget_name = str(cap.get("name") or "")
                    if state == "ENFORCED":
                        findings.append(
                            Finding(
                                id="CAP_ENFORCED",
                                severity="high",
                                project=project_id,
                                service_api=svc_api,
                                budget_name=budget_name or None,
                                message=(
                                    f"Spend cap for {display_name} ({svc_api}) at {amount_str} "
                                    "is ENFORCED (new usage in this service is currently paused)."
                                ),
                                fix=(
                                    f"Investigate spend first, then lift {budget_name} in Billing > Budgets & alerts "
                                    "if you want to resume (takes up to 1 hour, or resets next month)."
                                    if budget_name
                                    else "Investigate spend and lift the enforced cap if appropriate."
                                ),
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                id="CAP_PRESENT",
                                severity="info",
                                project=project_id,
                                service_api=svc_api,
                                budget_name=budget_name or None,
                                message=(
                                    f"Spend cap present for {display_name} ({svc_api}): "
                                    f"{amount_str} (state: {state})."
                                ),
                                fix="No action needed.",
                            )
                        )

        # 2. Non-cappable billable services -> check ordinary alert budget
        non_cappable_enabled = sorted(
            svc for svc in enabled_services if svc in NON_CAPPABLE_BILLABLE_SERVICES
        )
        if non_cappable_enabled:
            has_ordinary = any(
                is_ordinary_budget_covering_project(b, project_id, project_number)
                for b in budgets
            )
            if not has_ordinary:
                preview = ", ".join(non_cappable_enabled[:5])
                extra = (
                    f" (+{len(non_cappable_enabled) - 5} more)"
                    if len(non_cappable_enabled) > 5
                    else ""
                )
                findings.append(
                    Finding(
                        id="NO_ALERT_BUDGET",
                        severity="medium",
                        project=project_id,
                        message=(
                            f"Billable non-cappable services enabled ({preview}{extra}) with no "
                            "ordinary alert budget covering this project. Spend caps do not cover "
                            "these; alerts don't stop spend; use quotas/limits."
                        ),
                        fix=(
                            "Create an alert budget on the billing account for notifications, "
                            "and configure API quotas / resource limits to bound spend."
                        ),
                    )
                )

        # 3. Budgets covering this project without thresholdRules or notification targets
        for budget in budgets:
            refs = _budget_project_refs(budget)
            covers_project = (not refs) or budget_matches_project(
                budget, project_id, project_number
            )
            if not covers_project:
                continue
            has_thresholds = bool(budget.get("thresholdRules"))
            nr = budget.get("notificationsRule") or {}
            has_target = bool(
                nr.get("pubsubTopic")
                or nr.get("monitoringNotificationChannels")
                or nr.get("enableProjectLevelRecipients")
            )
            if not has_thresholds or not has_target:
                bname = str(budget.get("displayName") or budget.get("name") or "unnamed budget")
                missing_parts = []
                if not has_thresholds:
                    missing_parts.append("no thresholdRules")
                if not has_target:
                    missing_parts.append("no notifications target")
                findings.append(
                    Finding(
                        id="BUDGET_NO_ACTION",
                        severity="low",
                        project=project_id,
                        budget_name=str(budget.get("name") or "") or None,
                        message=(
                            f"Budget '{bname}' has {' and '.join(missing_parts)}, "
                            "so it will not trigger alerts."
                        ),
                        fix=(
                            "Add thresholdRules and a notification target (email recipients, "
                            "Pub/Sub topic, or Cloud Monitoring channel)."
                        ),
                    )
                )

        # 4. API keys audit
        key_findings, key_note = list_project_keys(runner, project_id)
        findings.extend(key_findings)
        if key_note:
            notes.append(key_note)

        # 5. Cloud Run maxScale audit
        if "run.googleapis.com" in enabled_services:
            try:
                raw_run = runner(["run", "services", "list", "--project", project_id])
                run_list = raw_run if isinstance(raw_run, list) else []
                findings.extend(audit_cloud_run_services(run_list, project_id))
            except GcloudError as exc:
                notes.append(f"could not list Cloud Run services ({exc})")
        else:
            notes.append("Cloud Run API not enabled (skipped)")

        project_audits.append(
            ProjectAudit(
                project_id=project_id,
                project_number=project_number,
                billing_enabled=True,
                billing_account_id=billing_account_id,
                billing_account_name=billing_account_name,
                status="audited",
                enabled_services=enabled_services,
                notes=notes,
                findings=findings,
            )
        )

    return AuditResult(projects=project_audits, budgets_by_account=budgets_cache)
