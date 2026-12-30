# V-Scanner setup

1. In `config/db.php`, set the MySQL database credentials. Create the `vscanner` database first.
2. Install Python 3 and NumPy (`pip install numpy`). If PHP cannot find Python, set `VSCANNER_PYTHON` to its full path.
3. On a fresh install, import `000_base_users.sql`, `001_security_scanner.sql`, `004_ml_threat_log.sql` and `005_ml_findings.sql` from `database/`, in that order. When upgrading an older install, skip `000` and import `database/001_security_scanner.sql` into the existing database. It migrates `password_hash` values into `password` as hashes (no plaintext is needed), maps legacy `user` roles to `developer`, and preserves account IDs and scan history. Back up the database before applying it. If you previously installed the 2FA version, also import `database/003_remove_2fa.sql` to remove its old user columns.
4. Create the first admin with `php database/seed_admin.php "Admin Name" admin@example.test`; provide the one-time temporary password securely. The admin changes that password after first login.
5. Ensure PHP has PDO MySQL, cURL, Fileinfo, DOM, and ZIP enabled. Upload storage is created outside `htdocs` at `C:\xampp\vscanner_uploads`.
6. Run the scan worker once with `php worker/run_scans.php`. On Linux cron, run `* * * * * cd /path/to/FYP1 && php worker/run_scans.php`; on Windows, schedule that command in Task Scheduler.
7. For authorized demonstrations, sign in as admin and enable Lab mode in Scanner Settings. Admin-created URL scans may then target localhost and RFC1918/IPv6 unique-local addresses; staff scans remain restricted from private ranges. Link-local and reserved ranges remain blocked. Use `http://127.0.0.1/FYP1/test_lab/` for the included local demo. Keep Lab mode off when private targets are not needed.

The login session cookie uses `Secure` when HTTPS is detected. Use HTTPS outside a local XAMPP demonstration. Imports and scans require the authorization checkbox.
