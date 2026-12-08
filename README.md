# VULNIQ V3 — Unified vulnerability reporting

Local Python / FastAPI application with custom HTML, CSS, vanilla JS and SVG charts. No CDN or Node.js runtime needed. Sources: Rapid7 InsightVM Europe and Sysdig Secure EU Central. Read-only data collection; refresh reads existing results and never launches a scan.

## Windows installation

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
notepad .env
```

Set the credentials (never put actual tokens in the browser or commit them):

```dotenv
RAPID7_API_KEY=your_platform_api_key
SYSDIG_API_TOKEN=your_sysdig_secure_api_token
```

Use API credentials limited to reading the appropriate products and team scope. Start:

```powershell
.\.venv\Scripts\python.exe app.py
```

Open http://127.0.0.1:8050. Select Global, Rapid7 or Sysdig, then click **Actualiser les résultats**. Demonstration mode works without credentials and uses separate, synthetic databases. Refresh is disabled in demonstration mode. The server is loopback-only and has no corporate user authentication; do not expose it on a network without adding authentication, authorization and HTTPS.

## Source contracts and Sysdig setup

* Rapid7: https://eu.api.insight.rapid7.com/vm/v4/integration (X-Api-Key), existing V2 collector.
* Sysdig: https://eu1.app.sysdig.com/secure/vulnerability/v1/runtime-results and /secure/vulnerability/v1/results/{resultId} (Bearer API token), current runtime result API. No CI/CD/registry-only resources are included.
* The exact authenticated response schema of the Sysdig tenant could not be verified during development. The adapter in `sysdig_collector.py` has **provisional** field aliases and cursor pagination, not a certified tenant integration. Its schema is configurable. Before relying on the figures, verify against the tenant's OpenAPI documentation and compare one complete collection with UI totals. The EU Swagger is at https://eu1.app.sysdig.com/secure/swagger.html; see https://docs.sysdig.com/en/developer-tools/sysdig-api/ and https://docs.sysdig.com/en/sysdig-secure/vm-runtime/.
* If the API uses different keys, copy `sysdig_schema.example.json` to `sysdig_schema.json`, edit the dotted field paths and set `SYSDIG_SCHEMA_FILE=sysdig_schema.json` in `.env` (run from project directory). Field paths refer to objects within the raw API result; ordered path lists are alternatives. `rows` and `findings` must point to complete lists. `asset_id` must be a stable runtime resource identifier, not a result or image identifier, and `asset_type` must indicate the resource kind. `assessed` or `detail_assessed` must denote the actual scan time, not the latest sighting or collection timestamp. `published` must denote the vulnerability publication date, not first seen. `score` must be a numeric CVSS score. Nested packages or separate detail pagination may require adapting the Python normalizer; it will refuse unknown/incomplete structures rather than assume zero findings. Pagination supports cursor/next-link, with total and has-more checks where supplied; verify the page size and termination semantics against your API. API access to the full runtime inventory, including zero-finding scan results, is required for reliable denominators. If the result list is not the full runtime resource inventory, the coverage denominator is only the returned records. Empty inventories are rejected unless explicitly allowed. Unknown publication dates and scan dates remain unknown.

## Metric definitions and important limitations

* Date filters: last 30 days (default), 90 days, six calendar months, custom; daily/monthly aggregation. Stock and SLA use the latest observed state within each bucket, never the sum of daily stock.
* Scan coverage: distinct source asset identifiers with a recorded assessment date in the selected window; previous snapshots are used to recover observed assessments. This is a lower bound, not a complete scan event log. Coverage rate is assets with a known assessment in the 30 days before the snapshot divided by the recorded inventory. Sysdig's runtime results may not include unscanned assets, so its coverage rate is not total infrastructure coverage.
* SLA: one asset is overdue when at least one included vulnerability has a publication date strictly more than 30 days before capture. The confirmed compliance denominator is assessed assets within 30 days; unknown classifications/dates do not count as compliant. This is not the vendor's built-in policy evaluation metric.
* Stock: distinct asset × vulnerability ID per source. Repeated package instances of a CVE on a resource are counted once. Sysdig uses its reported numeric CVSS score (highest reported score when duplicates differ); Rapid7 uses v3 with v2 fallback. Sysdig publication date uses the earliest reported date for repeated IDs. Unknown severity is retained; missing classification is isolated and disclosed. Obsolescence uses common regex and explicit Sysdig obsolete flags; review the regex for false positives, especially `unsupported`. End-of-support checks are excluded, not all CVEs on obsolete platforms.
* Global SI: **sum of source records, not deduplicated physical assets or CVEs**. A host seen by both products can count twice. Workloads and hosts are different resource types. A CMDB mapping and detailed findings from both tools would be necessary for a truly unique SI count. Rates are recomputed from summed numerators/denominators, never averaged. Unique global vulnerability definitions are not available. Only dates with snapshots from both sources and matching exclusion rules appear in combined trends. Source cards may show their independently latest available state. Source cards show last capture date and refresh failures; a failed refresh preserves the previous state. No fake zeros are inserted.
* Historical data: the two stores are independent. Sysdig history starts from the first collection. Rapid7 V2's optional historical reconstruction remains available; it is indicative. Do not mix it into audit figures unless validated. Existing Rapid7 history can be retained by copying the old `data/history.sqlite3` (after stopping V2 and ensuring WAL is checkpointed) or setting `DASHBOARD_DB` to its absolute path. No migration of old rows is required.
* Local persistence: aggregated daily snapshots and hashed assessment IDs; no credential storage in SQLite. Protect `.env` and databases with local file permissions.

## Automatic collection and CLI

```powershell
# Daily collection of both sources, nonzero exit code if either fails
.\.venv\Scripts\python.exe app.py --collect-all
# Independent collections
.\.venv\Scripts\python.exe app.py --collect
.\.venv\Scripts\python.exe app.py --collect-sysdig
# Optional Rapid7-only reconstruction (not Sysdig)
.\.venv\Scripts\python.exe app.py --backfill-months 6
```

Use Windows Task Scheduler with project folder as working directory. Schedule once per day; do not run concurrently with manual refresh. Each same-day successful snapshot replaces the previous daily state, and failed collectors do not overwrite existing history.

## Local REST API and checks

`GET /api/report?platform=all&mode=live&granularity=month&start=YYYY-MM-DD&end=YYYY-MM-DD`

`GET /api/export` uses the same query parameters. `POST /api/sync?platform=all` uses the page's anti-CSRF header; refresh only queries the configured source(s). Combined collection runs both independently and reports per-source status. No secrets are sent to the frontend.

```powershell
.\.venv\Scripts\python.exe -m unittest -v
```

Tests use synthetic data and mocked Sysdig responses. The tenant credentials, real API schema, real data counts and full browser rendering have not been verified. Validate production numbers and scope before audit use.
