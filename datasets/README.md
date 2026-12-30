# URL scan payload subset

The scanner reads `url_scan_payloads.json`, generated from these CSVs in the supplied `Archive.zip`:

- `SQLInjection_XSS_MixDataset.1.0.0.csv`
- `SQLInjection_XSS_CommandInjection_MixDataset.1.0.0.csv`

The original CSVs contain labeled examples (`Sentence` plus class columns); they are not loaded at runtime. The builder streams both CSVs and stores a small deduplicated subset (up to six SQLi and six XSS examples from each source). SQLi selection is limited to basic quote and tautology cases. XSS selection requires event markup and excludes script tags, JavaScript URLs, and external/data URLs. Destructive SQL, delay probes, data extraction, and command injection are excluded. The command-injection label is not used by this scanner.

To regenerate after obtaining `Archive.zip`:

```powershell
& 'C:\xampp\php\php.exe' datasets/build_url_scan_payloads.php 'C:\path\to\Archive.zip'
```

The generated JSON is the runtime input. If it is missing or invalid, the scanner has no dataset probes available.
