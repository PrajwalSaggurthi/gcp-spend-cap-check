# gcp-spend-cap-check

Is your Google Cloud project one leaked Gemini key away from a surprise bill? This free, **read-only** check tells you, for one project:

- whether **Gemini API, Vertex AI, Cloud Run and Cloud Run functions** each have a native **spend cap** (and whether a cap is currently ENFORCED, i.e. pausing new usage)
- whether other billable services (Compute Engine, BigQuery, Cloud SQL, Storage, Maps...) at least have an **alert budget**, and whether your budgets actually notify anyone
- whether any **API key is unrestricted** or allowed to call AI APIs
- whether any **Cloud Run service has no max-instances limit**

```bash
gcloud auth login        # uses your existing gcloud session
git clone https://github.com/PrajwalSaggurthi/gcp-spend-cap-check
python3 gcp-spend-cap-check/capcheck.py --project my-app-123
```

```text
[my-app-123] billing account 012345-6789AB-CDEF01
  - [HIGH] CAP_MISSING: Eligible service Gemini API (generativelanguage.googleapis.com) is enabled with no spend cap configured.
      fix: Create a spend cap for this service in Billing > Budgets & alerts (scope: this project + this service, action: cap spend).
  - [INFO] CAP_PRESENT: Spend cap present for Cloud Run (run.googleapis.com): 25 USD (state: CONFIGURED).
  - [LOW] BUDGET_NO_ACTION: Budget 'Silent Compute Budget' has no thresholdRules and no notifications target, so it will not trigger alerts.
  - [HIGH] KEY_UNRESTRICTED: API key Unrestricted Dev Key (key-unrestricted-1) has no restrictions at all and can call any enabled API.
  - [HIGH] KEY_ALLOWS_AI: API key Client Gemini Key (key-gemini-3) allows AI APIs (generativelanguage.googleapis.com); rotate if it ships in a client.
  - [MEDIUM] RUN_NO_MAX: Cloud Run service 'api-no-max' has no maxScale annotation (default is 100 instances per revision).
      fix: Set max instances <= 20, e.g. `gcloud run services update api-no-max --project=my-app-123 --max-instances=20`.

Summary: high=3, medium=2, low=2, info=1
```
(Sample from the test fixtures, shortened.)

Exit code is `1` when there is a high-severity finding, so it also works as a CI or cron check. Python 3.9+, standard library only. It never prints API key strings and makes no changes.

## What spend caps do and don't do

Native spend caps cover **one project + one eligible service per cap**, and only four services are eligible today (Gemini API, Vertex AI, Cloud Run, Cloud Run functions). When a cap is enforced, Google pauses **new** usage of that service in that project; in-flight work still finishes and is billed, and nothing is deleted. Enforcement uses estimated costs, so some overspend is possible: set the cap slightly below your real limit. Alert-only budgets never stop spending. See Google's [Create and manage spend caps](https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps).

Needs read access to the project, its services, API keys, Cloud Run services and the billing account's budgets (for example `Viewer` + `Billing Account Viewer`).

## Full kit

This free tool checks one project. The [Google Cloud Spend Cap Kit](https://saggurthi4.gumroad.com/l/gcp-spend-cap-kit) adds:

- audit of **every project** you can see, with JSON and Markdown reports
- `plan`: builds the exact Cloud Billing Budgets API payloads for every missing cap (dry run)
- `apply`: re-checks live budgets, skips caps that already exist, asks before creating each one
- `lift`: resumes a service after an enforced cap
- an API-key fix list, a first-hour bill-spike runbook and a setup checklist

## Limits

Spend caps are new and Google may change fields or eligible services; check the docs above. Does not cover organization/folder policies or reseller billing accounts. Independent project, not affiliated with Google.

MIT licensed.
