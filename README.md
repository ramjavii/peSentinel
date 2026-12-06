<p align="center">
  <img src="docs/assets/banner.svg" alt="peSentinel: Windows-PE malware analyzer on an OS protection and security core" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ramjavii/peSentinel/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ramjavii/peSentinel/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white">
  <img alt="Tests" src="https://img.shields.io/badge/tests-180%2B-22c55e">
  <img alt="MITRE ATT&CK" src="https://img.shields.io/badge/MITRE-ATT%26CK-ef4444">
  <img alt="Docker" src="https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-6366f1">
</p>

<p align="center">
  <a href="https://ramjavii.github.io/peSentinel/"><b>Live demo</b></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#web-dashboard">Dashboard</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="docs/chapter_mapping.md">Chapter mapping</a>
</p>

**peSentinel** is a static malware analyzer for Windows executables. Its *application*
is malware detection (hash reputation, YARA, PE heuristics, IOC extraction, MITRE ATT&CK
mapping); its *substance* is a miniature operating-system **protection and security
core** that implements the concepts of **Chapter 14 (Protection)** and **Chapter 15
(Security)** of the OS course text. Every detection signal runs inside its own
least-privilege protection domain, and every file or network access goes through an
access matrix, capabilities and stack inspection.

<p align="center">
  <img src="docs/assets/report.png" alt="peSentinel HTML report" width="100%">
</p>

## Highlights

| | |
|---|---|
| 🔍 **Five detection signals** | Hash reputation (MalwareBazaar / VirusTotal), PE heuristics, YARA, strings & IOCs, Windows security model |
| 🎯 **MITRE ATT&CK mapping** | Imports, strings and YARA hits are mapped to techniques such as T1055 Process Injection |
| 📊 **Visual reports** | Colour terminal output, plus a self-contained HTML report with gauges, entropy and byte charts |
| 🌐 **Web dashboard** | Drag and drop a file in the browser, get the report, or call the JSON API |
| 🧪 **Safe demo samples** | `pesentinel demo` writes harmless synthetic executables that trigger each detection |
| 🛡️ **OS protection core** | Access matrix, unforgeable capabilities, domains, stack inspection, revocation, RBAC |
| 🔐 **Security core** | Policy file, audit log, OTP auth, egress firewall, Tripwire integrity, Bayes, TCSEC C2 |
| 🐳 **Runs anywhere** | Docker image, GitHub Actions CI, no new runtime dependencies |

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 1. Make some harmless test files (valid PEs whose only code is `ret`)
pesentinel demo --out demo_samples

# 2. Scan one file
pesentinel scan --file demo_samples/injector_dropper.exe --offline

# 3. Scan a folder and write a visual report
pesentinel batch --folder demo_samples --offline --html report.html

# 4. Or open the web dashboard on http://127.0.0.1:8000
pesentinel serve --offline
```

Drop `--offline` to look hashes up in MalwareBazaar, or set `VIRUSTOTAL_API_KEY` in
`.env` to use VirusTotal instead (see `.env.example`).

## What it looks like

### In the terminal

<p align="center">
  <img src="docs/assets/terminal-scan.png" alt="pesentinel scan output" width="90%">
</p>

Batch scans end with a summary table:

<p align="center">
  <img src="docs/assets/terminal-batch.png" alt="pesentinel batch summary" width="80%">
</p>

### HTML report

`--html report.html` writes one file with no external requests, so it can be opened
offline or attached to an e-mail. It includes a threat-score gauge, how each signal
voted and how much it added to the score, section entropy against the packing
threshold, the byte distribution, every import (risky ones highlighted), IOCs, YARA
matches and the ATT&CK techniques with links to attack.mitre.org.

<p align="center">
  <img src="docs/assets/batch-report.png" alt="Batch HTML report summary" width="100%">
</p>
<p align="center">
  <img src="docs/assets/attack.png" alt="MITRE ATT&CK section of the report" width="100%">
</p>

### Web dashboard

```bash
pesentinel serve --offline                 # http://127.0.0.1:8000
docker build -t pesentinel . && docker run --rm -p 8000:8000 pesentinel
```

<p align="center">
  <img src="docs/assets/dashboard.png" alt="peSentinel web dashboard" width="100%">
</p>

Uploads are analysed statically, never executed, and deleted right after the scan.
The same scan is available as an API:

```bash
curl -F file=@sample.exe http://127.0.0.1:8000/api/scan          # JSON verdict
curl http://127.0.0.1:8000/api/health
```

## How it works

```mermaid
flowchart LR
    S[("sample.exe")] --> P[Pipeline]
    subgraph K["Protection kernel (TCB, Ch.14)"]
        AM[Access matrix] --- CAP[Capabilities]
        CAP --- SI[Stack inspection]
    end
    P -- enter_domain --> K
    subgraph D["Signals, each in its own least-privilege domain"]
        H["Hash reputation<br/><i>hash_signal</i>"]
        E["PE heuristics<br/><i>heuristic_signal</i>"]
        W["Windows model<br/><i>heuristic_signal</i>"]
        Y["YARA<br/><i>yara_signal</i>"]
        I["Strings / IOCs<br/><i>ioc_signal</i>"]
    end
    K --> H & E & W & Y & I
    H -- egress firewall --> MB[("MalwareBazaar / VT")]
    H & E & W & Y & I --> SC["Weighted scorer<br/>+ Bayes P(I|A)"]
    SC --> AT["MITRE ATT&CK mapper"]
    AT --> R{{"Terminal · HTML · JSON · Dashboard"}}
    POL[/"policy.yaml"/] -.-> K & SC
    K -.-> AU[("Audit log")]
```

1. **Policy** (`data/policy.yaml`) defines objects, domains, rights, RBAC roles,
   scoring weights, firewall allowlist and Bayes priors (Ch.15 §6.1).
2. The **pipeline** switches into each signal's protection domain. A signal can only
   touch what its domain grants: the IOC signal can READ the sample and nothing else;
   only the hash signal may make a NETWORK_CALL, and only to allowlisted hosts.
3. Each signal returns a verdict, a confidence, evidence and structured details.
4. The **scorer** combines them with policy weights and floor rules, then attaches the
   Bayes base-rate probability P(intrusion | alarm) to every alarm (Ch.15 §6.3).
5. The **ATT&CK mapper** turns the evidence into techniques, and the reporters render
   the result.

### Signals

| Signal | Domain | Looks at | Weight |
|---|---|---|---|
| `hash_reputation` | `hash_signal` | SHA-256 in MalwareBazaar or VirusTotal | 0.40 |
| `yara_signatures` | `yara_signal` | Family and behaviour rules; severity sets the verdict | 0.35 |
| `pe_heuristics` | `heuristic_signal` | Section entropy, packers, risky imports, section names, imphash | 0.25 |
| `strings_ioc` | `ioc_signal` | URLs, IPs, Run keys, ransom notes, wallets, suspicious commands | 0.20 |
| `windows_model` | `heuristic_signal` | UAC execution level, ASLR / DEP flags from the manifest | info |

Verdict thresholds are 0.30 (suspicious) and 0.60 (malicious), with floor rules so a
single high-confidence detection is never drowned out. All of it is tunable in
`policy.yaml`.

## Chapter coverage

- **Ch.14 Protection:** access matrix, capability lists, unforgeable capabilities,
  protection domains, least privilege, stack inspection (`doPrivileged`), declarative
  protection, revocation, RBAC.
- **Ch.15 Security:** OTP / challenge-response auth, security policy, vulnerability
  self-scan, signature + anomaly detection, Bayes P(I|A), Tripwire integrity, audit
  logging, egress firewall, TCSEC C2 self-classification, Windows security model,
  signed reports.

See [`docs/chapter_mapping.md`](docs/chapter_mapping.md) for every concept mapped to
its source file, and [`docs/architecture.md`](docs/architecture.md) for the changelog.

## Project structure

```
src/pesentinel/
  protection/   # Ch.14 TCB (access matrix, capabilities, domains, stack inspection)
  security/     # Ch.15 defenses (policy, audit, auth, firewall, integrity, selfscan, crypto, TCSEC)
  signals/      # hash, heuristics, YARA, strings/IOCs, windows_model, scorer, ATT&CK mapping
  core/         # pipeline, verdict, file info, terminal + HTML reports
  web/          # dashboard and JSON API (standard library only)
  demo/         # harmless synthetic PE builder
  cli.py        # Typer entrypoint: scan, batch, demo, serve
data/
  policy.yaml   # the living security document
  rules/        # YARA rule packs
scripts/        # demo-site builder, terminal screenshot capture
tests/          # 180+ tests
docs/           # architecture, chapter mapping, screenshots
```

## Development

```bash
pytest -q                            # run all tests
ruff check . && ruff format --check .  # lint + format
mypy src/pesentinel/protection       # strict typecheck on the TCB
python scripts/build_site.py         # build the GitHub Pages demo into site/
```

CI runs lint, the strict TCB type check and the test suite on Python 3.11 to 3.13,
builds and smoke-tests the Docker image, and publishes the demo site to GitHub Pages
on every push to `main`.

## Safety

peSentinel never executes the files it analyses. The demo samples are generated
locally, contain no malicious code, and exist only to exercise the detectors. If you
analyse real malware, do it in an isolated VM.

## License

MIT, see [LICENSE](LICENSE).
