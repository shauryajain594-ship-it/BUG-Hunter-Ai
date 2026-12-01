# BugHunter AI

BugHunter AI is a locally hosted, safety-first website audit tool. It crawls a bounded number of same-host pages, checks HTTP availability, identifies unavailable local image assets and missing image alternative text, checks several baseline security headers/cookie flags, and can optionally use Playwright to record JavaScript runtime errors and page screenshots. Findings are derived from observed responses; an informational “no issues detected” item is not a claim that the site is defect-free.

## Quick start on Windows 11

Install Python 3.10 or newer, then double-click `INSTALL.bat`. After installation, start the tool with `START.bat` and open `http://127.0.0.1:8000`.

`START.bat` also starts the deliberately buggy demo website at `http://127.0.0.1:8765`. The local demo exception is narrowly enabled only by that launcher and only for loopback on port 8765. To try it, enter `http://127.0.0.1:8765/`, confirm authorization, and start the audit. For any other target, private, loopback, reserved, and unresolved addresses remain blocked. Stop the backend with Ctrl+C; close the separate demo console when done.

For manual setup:

```powershell
py -3 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m playwright install chromium
$env:BUGHUNTER_DEMO_MODE='1' # only needed to audit the bundled local demo
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

The API is documented at `http://127.0.0.1:8000/docs`. Scan creation uses `POST /api/scans` with JSON such as `{"url":"https://example.org","authorized":true,"browser":false,"max_pages":12}`. Poll `GET /api/scans/{id}`. Export completed results using `/api/scans/{id}/report.json`, `.csv`, or `.html`.

## Architecture

The single local FastAPI service serves a lightweight responsive UI and JSON API. The scanner uses an async HTTP client and BeautifulSoup; Playwright is an optional browser layer. Scan metadata and result JSON are persisted in SQLite under `data/`. The API and worker are intentionally local-only in the launcher. The checks are conservative and rate-limited with a small delay between pages, depth capped at two, and a hard cap of 25 pages.

## Scope and limitations

This is a working core, not every feature in the original product brief. Implemented: URL validation, public-address checks, authorization confirmation, bounded same-host crawling, HTTP status failures, limited redirect checking, missing image assets, missing image alt attributes, basic response header checks, selected cookie checks, optional JavaScript runtime errors and screenshots, persistent scan history API, and JSON/CSV/HTML exports.

Not implemented: PDF export, AI-generated analysis/fixes, authenticated test accounts and user journeys, interactive button/form behavior testing, Lighthouse or axe-core scoring, full responsive layout analysis, CORS probing, active ZAP integration, directory-listing probes, comprehensive TLS analysis, continuous scheduling, user-configurable saved sites, streaming browser video, and PostgreSQL support. The interface and API do not fabricate results for these features. The current quality score is a transparent heuristic, not a Lighthouse score or certification.

## Free Render deployment (testing/personal use)

The repository includes a free Render Blueprint in `render.yaml`. It uses `requirements-free.txt`, so Chromium/browser screenshots are omitted from the free deployment. Scan history is kept in SQLite on temporary storage and can disappear whenever Render restarts or spins the service down; do not treat the hosted history as durable. Free web services can sleep after inactivity and take about a minute to wake. Render currently documents these free-plan limits and the lack of persistent disks in its [free service documentation](https://render.com/docs/free).

To deploy: create a GitHub account if needed, create a **private** repository, and upload the contents of this project folder to the repository root. In Render, sign up and choose **New → Blueprint**, connect GitHub, select that repository, and approve the Blueprint. Check that the service plan is **Free** before proceeding. Render will build the Python app and generate `BUGHUNTER_ACCESS_TOKEN`. When deployment finishes, open its `https://…onrender.com` URL; copy the token from the Render service's Environment settings and paste it into the access-token field on the site. Keep the token private. On a later restart or redeploy, scan history might be gone. The free deployment does not run Playwright/Chromium checks. Render can suspend free services after monthly usage limits or unusually high outbound traffic; check the dashboard and current plan terms.

The public health endpoint is intentionally unauthenticated for monitoring. The demo exception is not enabled in the hosted service. Do not offer this as an open public scanning service or share the token with untrusted users: authorization is an attestation checkbox, not a verification process, and the shared-token setup is not multi-user authentication. DNS answers are validated but not pinned at connection time, so DNS rebinding and other hostile multi-tenant abuse are not fully mitigated. Use this only for personal testing until domain allowlisting, pinned DNS transport, per-user authentication, and stronger abuse controls are implemented. I cannot create the Render service on your behalf without access to your account; these steps let you create it yourself.

## Safety notes

Only scan sites you own or have explicit permission to test. The tool does not attempt exploitation, brute force, credential bypass, purchases, messages, or production data changes. It blocks non-public DNS results and rejects non-HTTP schemes and credential-bearing URLs. Production mode requires a generated access token and disables interactive API docs. The scanner still does not pin DNS answers at the transport layer, so it is not suitable for hostile multi-tenant deployment. No AI provider is contacted and API keys are not required; provider configuration is reserved for a future implementation.

## Troubleshooting

If browser checks are unavailable, run `python -m playwright install chromium`. HTTP scanning works without Chromium. If port 8000 is occupied, stop the other process or change the port in `START.bat`. Do not enable `BUGHUNTER_DEMO_MODE` for ordinary use; it is only intended for the bundled test site.
