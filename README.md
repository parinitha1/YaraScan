# 🔍 YARA File Scanner

A Python-based static file scanner that uses [YARA](https://virustotal.github.io/yara/) rules to detect suspicious patterns across files — and generates a clean HTML report with match details, file hashes, and severity ratings.

Built as a learning project to understand YARA rule syntax, malware pattern matching, and security tooling.

---

## 📸 What It Does

- Scans files or entire directories against a set of YARA rules
- Shows which rules matched, which strings triggered, and at what byte offsets
- Calculates MD5 + SHA256 hashes for every file
- Outputs a self-contained HTML report with severity-based colour coding
- Optionally exports a structured JSON report for further processing

---

## 🧠 What I Learned

| Concept | Where it applies |
|---|---|
| YARA rule syntax (meta, strings, condition) | `rules/*.yar` |
| Compiled rulesets and scanning with yara-python | `scanner.py` |
| File hashing (MD5, SHA256) | `scanner.py → hash_file()` |
| Dataclasses for clean data modelling | `scanner.py → FileScanResult` |
| HTML report generation | `report.py` |
| CLI argument parsing with argparse | `cli.py` |

---

## 🚀 Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

> **Note**: `yara-python` requires YARA to be installed on your system.
> - **Ubuntu/Debian**: `sudo apt install yara`
> - **macOS**: `brew install yara`
> - **Windows**: Install via [official releases](https://github.com/VirusTotal/yara/releases)

### 2. Run a scan

```bash
# Scan the included samples folder
python cli.py scan ./samples --rules ./rules

# Scan a custom directory and export JSON too
python cli.py scan /path/to/files --rules ./rules --output my_report.html --json

# Flat scan (no subdirectories)
python cli.py scan ./samples --rules ./rules --no-recursive
```

### 3. Open the report

```bash
open report_<timestamp>.html   # macOS
xdg-open report_<timestamp>.html  # Linux
```

---

## 📁 Project Structure

```
yara-scanner/
├── rules/
│   └── suspicious_strings.yar    # Detection rules
├── samples/
│   ├── benign_script.py          # Clean test file
│   ├── suspicious_sample.py      # Should trigger rules
│   └── eicar_test.txt            # Standard AV test string
├── scanner.py                    # Core scanning logic
├── report.py                     # HTML + JSON report generation
├── cli.py                        # CLI entry point
├── requirements.txt
└── README.md
```

---

## 📝 Writing Your Own Rules

YARA rules follow this structure:

```yara
rule my_rule_name
{
    meta:
        author      = "Your Name"
        description = "What this rule detects"
        severity    = "high"   // high | medium | low | info

    strings:
        $text   = "suspicious string" nocase
        $hex    = { DE AD BE EF }
        $regex  = /pattern[0-9]+/

    condition:
        any of them        // match if ANY string is found
        // all of them     // match if ALL strings are found
        // 2 of them       // match if at least 2 strings are found
        // $text and $hex  // boolean logic
}
```

Add your `.yar` files to the `rules/` directory and they'll be picked up automatically.

---

## 🧪 Testing

The `samples/` folder includes:

| File | Purpose | Expected Result |
|---|---|---|
| `benign_script.py` | Normal Python file | ✅ Clean |
| `suspicious_sample.py` | Contains `eval(base64_decode`, `cmd.exe` strings | ⚡ Flagged |
| `eicar_test.txt` | [EICAR test string](https://www.eicar.org/download-anti-malware-testfile/) | ⚡ Flagged |

---

## 🔧 Extending This Project

Ideas for taking this further:

- [ ] Add a `--severity` filter to only report high/medium matches
- [ ] Pull community rules from [awesome-yara](https://github.com/InQuest/awesome-yara)
- [ ] Add PE header analysis for Windows executables
- [ ] Build a web UI with Flask/FastAPI
- [ ] Integrate with VirusTotal API to cross-check hashes
- [ ] Add YARA rule linting / validation command

---

## 📚 Learning Resources

- [YARA Official Docs](https://yara.readthedocs.io/)
- [Writing YARA Rules — VirusTotal Blog](https://virustotal.github.io/yara/)
- [awesome-yara — Community Rule Collections](https://github.com/InQuest/awesome-yara)
- [yara-python Docs](https://yara-python.readthedocs.io/)

---

## 📄 License

MIT
