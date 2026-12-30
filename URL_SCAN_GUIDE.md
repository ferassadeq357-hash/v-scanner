# URL Scan: How It Works

This guide explains the URL-scanning flow currently implemented in V-Scanner, from the form submission through the worker and report.

## 1. Submit a URL

Open `scan_target.php` while signed in as an administrator or staff member. The form collects:

- Target name and an `http://` or `https://` URL.
- Scan type: `full`, `sql_injection`, or `xss`.
- Depth: `basic`, `medium`, or `deep`.
- A required confirmation that you own the site or have written permission to test it.

The page checks the role, CSRF token, URL scheme, input lengths, scan type, depth, and confirmation. It inserts the scan into `scan_targets` with status `pending`, along with the user ID, authorization time, and client IP. It does **not** run the network scan during the page request.

Main files: `scan_target.php`, `config/session.php`, and `config/security.php`.

## 2. Worker starts the scan

Run the worker from the project directory:

```powershell
& 'C:\xampp\php\php.exe' worker/run_scans.php
```

The worker takes one pending URL scan, locks its row, changes its status to `in_progress`, and calls `run_url_scan()`. One invocation handles at most one URL scan and one code scan. To process scans automatically, schedule this command with Windows Task Scheduler or cron. If no worker is running, scans remain `pending`.

Main file: `worker/run_scans.php`.

## 3. Target and SSRF checks

Before sending requests, `includes/url_scanner.php` parses the URL, checks the scheme and host, resolves the host to IP addresses, and rejects hosts that cannot be resolved or resolve to disallowed ranges.

- Public IP addresses are allowed by default.
- With Lab mode enabled, admin-created URL scans may target localhost, RFC1918 IPv4 ranges, and IPv6 unique-local addresses.
- Private-address access is not enabled for staff-created scans.
- Link-local and reserved ranges remain blocked.
- The crawler only follows links on the starting host and does not follow HTTP redirects.

Lab mode is controlled from **Admin → Scanner Settings** and stored in `settings`. Do not enable it unless private targets are needed for an authorized lab.

## 4. Crawl and request limits

The crawler uses PHP cURL for HTTP requests and `DOMDocument` to read anchors and forms. It collects:

- Existing GET query parameters from the URL.
- Form actions, methods, and named input, textarea, and select fields.
- Same-host links, subject to the depth and page limits.

Configured crawl limits are:

| Depth | Link levels | Maximum pages |
|---|---:|---:|
| Basic | 1 | 10 |
| Medium | 2 | 50 |
| Deep | 3 | 150 |

The scan also has a 300-request cap, a 12-second cURL timeout per request, a scanner-identifying User-Agent, and a request delay of at least 0.2 seconds (up to 5 requests per second). Basic depth can include links one level below the starting page, up to its 10-page cap.

## 5. SQL injection checks

The scanner uses a filtered subset generated from the two CSV files in `Archive.zip`:

- `SQLInjection_XSS_MixDataset.1.0.0.csv`
- `SQLInjection_XSS_CommandInjection_MixDataset.1.0.0.csv`

The generated file is `datasets/url_scan_payloads.json`. For each GET query parameter, SQLi or full scans try up to three selected SQLi examples. GET form fields receive one selected SQLi example. The scanner looks for database error text associated with MySQL/MariaDB, PostgreSQL, SQLite, Oracle, SQL Server, and SQLSTATE. A matching response is saved as a high-severity SQLi finding.

The full CSVs are labeled machine-learning datasets, not a ready-to-send test suite. The builder selects a small set of quote/tautology examples and excludes destructive, delay, data-extraction, and command-execution patterns. The second CSV's `CommandInjection` class is intentionally not sent by this SQLi/XSS scanner. These checks detect database error signatures; they do not compare true/false responses to confirm boolean-based SQLi.

To regenerate the subset from the archive, run:

```powershell
& 'C:\xampp\php\php.exe' datasets/build_url_scan_payloads.php 'C:\path\to\Archive.zip'
```

## 6. Reflected XSS checks

For GET query parameters and GET form fields, when the type is `xss` or `full`, the scanner selects examples labeled XSS in the generated corpus and prepends a unique marker. It flags a finding when the exact injected value is present in the response body. POST forms are collected but not submitted.

This is a simple reflection check: the current version does not parse the response to prove the marker is unescaped in a specific dangerous HTML, attribute, or script context. Treat results as findings to review, not proof that a browser exploit will execute.

The project keeps only the selected examples in `datasets/url_scan_payloads.json`, rather than loading the entire archive during scans. `datasets/build_url_scan_payloads.php` documents the selection filters and source CSV names.

## 7. Save results and show status

The worker stores findings in `scan_findings`, including vulnerability type, severity, URL, parameter, payload, evidence, context, and recommendation. It updates `scan_targets` with the final status, page count, request count, finish time, or error message.

The page calls `scan_status.php` every second for scans shown in its recent-target cards. The bar displays these phases:

1. **Queued** — waiting for the worker (`pending`).
2. **Scanning** — crawler and parameter checks are running (`in_progress`).
3. **Completed** — scan is finished and the report is ready (`completed`).

If the worker records an error, the card shows **Failed**. The displayed bar is stage-based (12%, 58%, 100%); it is not a measurement of completed requests. The status endpoint only reports state; live page/request counters are written by the worker when the scan finishes.

Related files: `scan_status.php`, `assets/js/scan_target.js`, `assets/assets/css/scan_target.css`, `history.php`, and `report.php`.

## 8. Local demonstration

The included intentionally vulnerable app is in `test_lab/index.php`. Start it locally:

```powershell
& 'C:\xampp\php\php.exe' -S 127.0.0.1:8090 -t test_lab
```

Then submit one of these URLs through the scan form:

```text
http://127.0.0.1:8090/?id=1
http://127.0.0.1:8090/?q=hello
http://127.0.0.1:8090/?id=1&q=hello
```

The SQLi example interpolates `id` into a SQLite query; the XSS example reflects `q` into the response. Enable Lab mode as admin before scanning localhost, and keep the demo limited to your own machine.

## 9. Why a scan can stay pending

Submitting the form only queues the job. Run `worker/run_scans.php` manually or configure it in Task Scheduler/cron. If the worker runs, but a scan ends as `failed`, inspect the scan record's `error_message` and application/PHP logs. A private target can also be blocked when Lab mode is off, when the scan was created by staff, or when DNS resolves to a link-local/reserved address.
