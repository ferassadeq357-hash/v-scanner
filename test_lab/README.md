# Intentionally vulnerable scanner demo

This app contains a deliberate SQL injection in its `id` query and reflected XSS in `q`. Run only on localhost and only for the FYP demonstration. With PHP SQLite enabled: `php -S 127.0.0.1:8090 -t test_lab`. Turn on Lab mode as admin, then scan `http://127.0.0.1:8090/`.
