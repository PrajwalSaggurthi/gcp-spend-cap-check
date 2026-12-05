"""Verified Google Cloud spend cap facts, constants, and helper mappings."""

from __future__ import annotations

# Official Google Cloud spend-cap eligible services and their Cloud Billing service IDs.
# Kept in ONE authoritative dict so new eligible services only need to be added here.
ELIGIBLE_SERVICES: dict[str, dict[str, str]] = {
    "generativelanguage.googleapis.com": {
        "service_id": "services/AEFD-7695-64FA",
        "short_name": "gemini",
        "display_name": "Gemini API",
    },
    "aiplatform.googleapis.com": {
        "service_id": "services/C7E2-9256-1C43",
        "short_name": "vertex",
        "display_name": 'Vertex AI / "Gemini Enterprise Agent Platform"',
    },
    "run.googleapis.com": {
        "service_id": "services/152E-C115-5142",
        "short_name": "run",
        "display_name": "Cloud Run",
    },
    "cloudfunctions.googleapis.com": {
        "service_id": "services/29E7-DA93-CA13",
        "short_name": "functions",
        "display_name": "Cloud Run functions",
    },
}

# Billable services NOT covered by native Google Cloud spend caps.
NON_CAPPABLE_BILLABLE_SERVICES: set[str] = {
    "compute.googleapis.com",
    "container.googleapis.com",
    "sqladmin.googleapis.com",
    "bigquery.googleapis.com",
    "storage.googleapis.com",
    "firestore.googleapis.com",
    "maps-backend.googleapis.com",
    "places-backend.googleapis.com",
    "geocoding-backend.googleapis.com",
    "directions-backend.googleapis.com",
    "routes.googleapis.com",
    "translate.googleapis.com",
    "vision.googleapis.com",
    "speech.googleapis.com",
    "texttospeech.googleapis.com",
    "cloudbuild.googleapis.com",
    "artifactregistry.googleapis.com",
    "pubsub.googleapis.com",
    "spanner.googleapis.com",
    "dataflow.googleapis.com",
    "dataproc.googleapis.com",
    "redis.googleapis.com",
    "secretmanager.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
}

AI_API_TARGETS: set[str] = {
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
}

DEFAULT_CLOUD_RUN_MAX_INSTANCES = 100
RECOMMENDED_CLOUD_RUN_MAX_INSTANCES = 20
RUN_SERVICE_MAX_SCALE_ANNOTATION = "run.googleapis.com/maxScale"
RUN_REVISION_MAX_SCALE_ANNOTATION = "autoscaling.knative.dev/maxScale"

SPEND_CAP_THRESHOLD_RULES: list[dict[str, float]] = [
    {"thresholdPercent": 0.5},
    {"thresholdPercent": 0.8},
    {"thresholdPercent": 1.0},
]

CREDIT_TYPES_TREATMENT = "EXCLUDE_ALL_CREDITS"
CALENDAR_PERIOD = "MONTH"
SPEND_CAP_INPUT_CONFIGURED = "CONFIGURED"
SPEND_CAP_INPUT_AWAITING_NEXT_PERIOD = "AWAITING_NEXT_PERIOD"

BILLING_BUDGETS_API_BASE = "https://billingbudgets.googleapis.com/v1"
KEYS_CONSOLE_URL_TEMPLATE = "https://console.cloud.google.com/apis/credentials?project={project}"
DOCS_SPEND_CAPS_URL = "https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps"
DOCS_BUDGET_API_SPEND_CAP_URL = "https://docs.cloud.google.com/billing/docs/how-to/budget-api-spend-cap"


def resolve_service_aliases(names: list[str] | None) -> set[str]:
    """Resolve short aliases, API hostnames, or billing service IDs to canonical API names."""
    if not names:
        return set(ELIGIBLE_SERVICES.keys())

    by_short = {meta["short_name"].lower(): api for api, meta in ELIGIBLE_SERVICES.items()}
    by_id = {meta["service_id"].lower(): api for api, meta in ELIGIBLE_SERVICES.items()}
    by_api = {api.lower(): api for api in ELIGIBLE_SERVICES}

    resolved: set[str] = set()
    for raw in names:
        token = raw.strip().lower()
        if not token:
            continue
        if token in by_api:
            resolved.add(by_api[token])
        elif token in by_short:
            resolved.add(by_short[token])
        elif token in by_id:
            resolved.add(by_id[token])
        else:
            valid = ", ".join(meta["short_name"] for meta in ELIGIBLE_SERVICES.values())
            raise ValueError(f"Unknown eligible service '{raw}'. Valid options: {valid}")
    return resolved


def mask_secret(value: str | None) -> str:
    """Return a masked representation of a secret string without revealing the secret."""
    if not value:
        return ""
    if len(value) <= 8:
        return "****"
    return f"****{value[-4:]}"
