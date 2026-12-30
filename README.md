# V-Scanner

A web vulnerability scanner for SQL injection and reflected XSS. Rule-based checks find candidates, and a Random Forest model verifies URL-scan findings.

Built as a Final Year Project with PHP, MySQL and Python.

> **Only scan systems you own or have written permission to test.**

## Features

- **URL scanning:** same-host crawling, with SQLi and reflected XSS probes on GET parameters and GET forms
- **Source-code scanning:** static checks on an uploaded file or ZIP archive (PHP, JavaScript, HTML)
- **ML payload classifier:** labels input as Benign, SQLi or XSS, and logs blocked payloads with a confidence score
- **Reports:** scan history and CSV export
- **Roles:** administrator and staff accounts
- **Safety limits:** authorization confirmation, private-address blocking, a 300-request cap and a request delay

## Model results

Test accuracy is 99.31% on an 80/20 split of the project dataset. This measures payload classification, not how many real-world vulnerabilities the scanner finds. See [ml/README.md](ml/README.md) for the full metrics and known limits.

## Requirements

- PHP 8 with PDO MySQL, cURL, Fileinfo, DOM, ZIP and mbstring
- MySQL or MariaDB
- Python 3 with NumPy

## Setup

The folder must be named `FYP1`, because some redirects use that path:

```bash
git clone https://github.com/ferassadeq357-hash/v-scanner.git FYP1
```

Put it in your web root (for XAMPP, `C:\xampp\htdocs\FYP1`), then follow [SETUP.md](SETUP.md).

| Environment variable | Purpose |
|---|---|
| `VSCANNER_DB_HOST`, `VSCANNER_DB_NAME`, `VSCANNER_DB_USER`, `VSCANNER_DB_PASS` | Database connection |
| `VSCANNER_PYTHON` | Full path to Python |
| `VSCANNER_PHP` | Full path to the PHP CLI |

[URL_SCAN_GUIDE.md](URL_SCAN_GUIDE.md) explains how a URL scan works.

## Intentionally vulnerable demos

`test_lab/` and `demo_targets/` contain deliberate vulnerabilities for local demonstrations. **Delete both folders before deploying to a public server.**

## Limitations

- SQLi detection relies on visible database errors, so blind SQLi is not detected.
- XSS detection is a reflection check. Review each finding manually.
- POST forms are not tested.
