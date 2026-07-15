# CloudSentinel — AWS Cloud Security Posture Management Platform

![Python](https://img.shields.io/badge/Python-3.13-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.136-009688)
![React](https://img.shields.io/badge/React-19-61DAFB)
![License](https://img.shields.io/badge/License-MIT-green)

A Python-based CSPM tool that audits AWS environments against CIS AWS Foundations Benchmark controls, scores misconfiguration risk using a CVSS-inspired model, maps every finding to MITRE ATT&CK, and generates remediation guidance — with a live React dashboard and REST API on top.

## Highlights

- **15** CIS Benchmark checks across IAM, S3, and EC2
- **15** MITRE ATT&CK technique mappings
- **CVSS-inspired** risk scoring using impact and exploitability
- **React + FastAPI** — live dashboard backed by a REST API
- **HTML reports** — standalone, shareable output
- **API key authentication** on all scan/data endpoints
- **Validation workflow** confirming detections before and after remediation

![Dashboard Screenshot](docs/screenshot-dashboard.png)

## Why CloudSentinel?

Most cloud security scanners stop at:

> FAIL — S3 bucket is public.

CloudSentinel goes a step further and explains:

- **Why** the finding matters
- **How** an attacker could exploit it
- **How severe** the issue is (CVSS-inspired score)
- **Which MITRE ATT&CK technique** it maps to
- **Exactly how to remediate it**, with the AWS CLI command included

The goal isn't just to detect cloud misconfigurations — it's to help a security analyst prioritize and fix them.

## Example Workflow

1. Trigger a scan from the dashboard (or `POST /scan`)
2. The collector pulls IAM, S3, and EC2 state via boto3
3. All 15 checks run against the collected data
4. Failures get a risk score, MITRE mapping, and remediation command
5. Findings appear live on the dashboard, sorted by risk
6. Apply the suggested fix, re-scan, and confirm the finding clears

## Architecture

```mermaid
flowchart TD
    A[AWS Account<br/>boto3-compatible] --> B[Resource Collector<br/>pulls IAM, S3, EC2 state]
    B --> C[(SQLite<br/>resource inventory)]
    C --> D[Check Engine<br/>15 checks → PASS / FAIL / NOT_APPLICABLE]
    D --> E[Risk Scoring<br/>CVSS-style impact + exploitability]
    E --> F[Finding Enrichment<br/>attacker narrative, MITRE mapping, remediation]
    F --> G[HTML Report]
    F --> H[FastAPI API]
    H --> I[React Dashboard]
```

## The 15 Checks

| Check ID | Description | Service | Severity |
|---|---|---|---|
| CIS-1.5 | Root account has no MFA | IAM | Critical |
| CIS-2.1 | S3 bucket is publicly readable | S3 | Critical |
| CIS-2.1.2 | S3 bucket policy allows wildcard principal | S3 | Critical |
| CIS-4.3 | Security group allows ALL traffic from 0.0.0.0/0 | EC2 | Critical |
| CIS-4.4 | EC2 instance has public IP with permissive security group | EC2 | Critical |
| CIS-4.1 | Security group allows SSH from 0.0.0.0/0 | EC2 | High |
| CIS-4.2 | Security group allows RDP from 0.0.0.0/0 | EC2 | High |
| CIS-1.10 | IAM user has console access without MFA | IAM | High |
| CIS-1.16 | AdministratorAccess attached directly to user | IAM | High |
| CIS-2.1.1 | S3 bucket not encrypted at rest | S3 | Medium |
| CIS-1.8 | IAM account password policy is weak or missing | IAM | Medium |
| CIS-2.2 | S3 bucket versioning disabled | S3 | Medium |
| CIS-1.12 | Active access key requires last-used verification | IAM | Medium |
| CIS-1.14 | IAM access key older than 90 days | IAM | Medium |
| CIS-1.15 | IAM user has inline policies | IAM | Low |

## API

All endpoints except `/` require an `x-api-key` header — this prevents unauthorized scan execution or data access, since a scan modifies the SQLite resource snapshot and enumerates live account data.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Service status — no auth required |
| POST | `/scan` | Runs collector, refreshes resource snapshot |
| GET | `/findings` | All FAIL findings, enriched |
| GET | `/checks` | All check results (PASS + FAIL + NOT_APPLICABLE) |
| GET | `/inventory` | Resource counts by type |
| GET | `/report` | Generates and returns the HTML report |

**Example: `GET /findings`**

```json
{
  "total_findings": 14,
  "findings": [
    {
      "check_id": "CIS-2.1",
      "title": "S3 bucket is publicly readable",
      "resource_id": "cloudsentinel-demo-bucket",
      "severity": "CRITICAL",
      "risk_score": 92,
      "why_it_matters": "No public access block configuration found - bucket may be publicly accessible.",
      "attacker_impact": "Anyone on the internet can read bucket contents without authentication — reconnaissance, data exposure, possible credential leakage.",
      "mitre": "T1530 (Data from Cloud Storage Object)",
      "remediation": "aws s3api put-public-access-block --bucket cloudsentinel-demo-bucket --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
      "reference": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
    }
  ]
}
```

Interactive docs (Swagger UI) available at `/docs` once the server is running.

## Validation

Detection logic was spot-checked with a before/after test on CIS-2.1 (public S3 bucket) — confirming the check correctly flags the misconfiguration and correctly clears once remediation is applied:

```text
Before Fix
----------
Bucket has no public access block configured.
Check result: FAIL — No public access block configuration found.

Applying fix: put_public_access_block(...)

After Fix
---------
Bucket now has public access fully blocked.
Check result: PASS — All public access blocked.
```

**Result:** CloudSentinel correctly detected the misconfiguration and correctly confirmed remediation after the fix was applied.

Full script: [`app/validate.py`](app/validate.py)

## Tech Stack

**Backend:** Python, FastAPI, boto3, SQLite, moto
**Frontend:** React, Vite
**Security Standards:** CIS AWS Foundations Benchmark, MITRE ATT&CK

## A Note on the Testing Environment

This project was developed and validated against **moto**, a Python library that mocks AWS services in-process using the real `boto3` SDK and API surface. This was a deliberate choice: AWS's India KYC verification process requires government ID submission to activate a live account, which I chose not to complete for this project.

The resource collector is written against the standard `boto3` client interface, so pointing it at a live AWS account instead of moto is a configuration change, not a rewrite — the same code, checks, scoring, and enrichment logic apply either way.

## Setup

### Backend

```bash
cd app
pip install -r requirements.txt
py main.py
```

API runs at `http://127.0.0.1:8000`. Interactive docs at `http://127.0.0.1:8000/docs`.

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Dashboard runs at `http://localhost:5173`.

### Run a scan manually

```bash
cd app
py collector.py   # collect resources
py checks.py      # run all 15 checks
py enrichment.py  # view enriched findings
py report.py      # generate HTML report
```

Or trigger everything via the dashboard's "Run Scan" button, or `POST /scan` on the API.

## Screenshots

| Dashboard | HTML Report | API Docs |
|---|---|---|
| ![Dashboard](docs/screenshot-dashboard.png) | ![Report](docs/screenshot-report.png) | ![Swagger](docs/screenshot-swagger.png) |

<details>
<summary><strong>More screenshots</strong> — findings by severity, and the Passing tab</summary>

Findings can be filtered by risk score, and passing checks are shown separately — not just failures.

| Critical | High |
|---|---|
| ![Critical findings](docs/screenshot-findings-critical.png) | ![High findings](docs/screenshot-findings-high.png) |

| Medium | Low |
|---|---|
| ![Medium findings](docs/screenshot-findings-medium.png) | ![Low findings](docs/screenshot-findings-low.png) |

**Passing checks** — the 13 controls that passed this scan, not just the 14 that failed:

![Passing checks](docs/screenshot-passing.png)

</details>

## Roadmap

- Historical scan storage + trend graphs
- Full resource inventory browser (Resources tab)
- Lean CloudTrail-based detection layer (root login without MFA, disabled logging, anomalous API calls) — deliberately deferred to avoid duplicating [HybridGuard's](https://github.com/karthikreddydyapa/HybridGuard) correlation engine architecture
- Validated against a live AWS account
- `v1.0` release tag once the above lands

## Related Project

[HybridGuard](https://github.com/karthikreddydyapa/HybridGuard) — a SIEM+EDR hybrid platform detecting 12 MITRE ATT&CK techniques across host/network telemetry. CloudSentinel extends this detection engineering focus into cloud infrastructure.

## License

MIT — see [LICENSE](LICENSE).

---

Built by Karthik Reddy Dyapa | [LinkedIn](https://linkedin.com/in/DyapaKarthikReddy)