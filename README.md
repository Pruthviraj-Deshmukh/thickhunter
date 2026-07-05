# 🔬 thickhunter — Interactive Thick Client Pentesting Tool

**thickhunter** is an interactive CLI tool for security testing thick client and desktop
applications built on **.NET** and **Java** platforms. It guides you through every phase
of a thick client penetration test, prompts for human input wherever manual inspection
is required, and generates comprehensive HTML + Markdown reports.

---

## Features

| # | Module | Description |
|---|--------|-------------|
| 1 | **Binary Analysis** | PE header inspection, ASLR/DEP/CFG protection checks, .NET vs Java detection, packer/obfuscator identification |
| 2 | **Configuration Analysis** | Scans for hardcoded secrets (API keys, passwords, tokens), debug artifacts, weak crypto, insecure CORS, connection strings |
| 3 | **Storage & Registry** | Windows Registry guidance, SQLite database scanning, local file storage analysis for sensitive data |
| 4 | **Memory & Process Analysis** | Process discovery, live memory reading (Windows/Linux), minidump scanning, ASCII/Unicode string extraction, secret pattern matching in memory |
| 5 | **Privilege Escalation** | Unquoted service path detection, weak file permissions, AlwaysInstallElevated check, scheduled task analysis, IPC abuse potential |
| 6 | **DLL Hijacking** | 70+ known hijackable DLLs, DLL search order analysis, Procmon-based detection guidance, SxS/manifest analysis, .NET-specific hijacking |
| 7 | **Insecure Deserialization** | 14 .NET + 12 Java deserialization sink patterns, ysoserial/ysoserial.net guidance, gadget chain references |
| 8 | **Dependency Check** | Parses packages.config, .csproj, pom.xml, build.gradle; checks against curated CVE database; recommends OWASP Dependency-Check |
| 9 | **Network Analysis** | Endpoint discovery (HTTP, TCP, JDBC, LDAP, JNDI), SSL/TLS validation weakness detection, proxy configuration, protocol analysis |
| 10 | **Decompilation** | Automates dnSpy/ILSpy (.NET) and jadx (Java) decompilation, automatic chaining into secrets + deserialization scanners |
| 11 | **Report Generation** | Generates HTML (dark theme) and Markdown reports with severity breakdowns, evidence, and remediation advice |

### Pipeline Automation

When decompilation completes successfully, thickhunter **automatically scans the
decompiled source code** for hardcoded secrets and deserialization sinks — no
manual path entry required.

```
Binary (.exe/.dll/.jar)
  │
  ▼
Binary Analysis ──► PE headers, protections, packer detection
  │
  ▼
Decompilation ──► dnSpy/ILSpy/jadx → ./decompiled/
  │
  ├──► Config Analysis ──► Auto-scans ./decompiled/ for secrets, creds, debug flags
  │
  └──► Deserialization ──► Auto-scans ./decompiled/ for BinaryFormatter, ObjectInputStream, etc.
  │
  ├──► Memory Analysis ──► Live process memory + minidump scanning for secrets
  │
  ▼
Privesc, DLL Hijacking, Network, Storage, etc.
  │
  ▼
HTML + Markdown Report
```

---

## Installation

### Requirements

- Python 3.8+
- No additional Python packages required (stdlib only)

### Setup

```bash
# Clone or copy the thickhunter directory into your project
# Then run directly:
python thickhunter/cli.py [target_directory]

# Or as a module:
python -m thickhunter.cli [target_directory]
```

### Optional External Tools

thickhunter works standalone as a guided analysis tool, but these external tools
enable **automated decompilation**:

| Tool | For | Download |
|------|-----|----------|
| **dnSpy** | .NET decompilation | https://github.com/dnSpy/dnSpy/releases |
| **ILSpy** | .NET decompilation | https://github.com/icsharpcode/ILSpy/releases |
| **jadx** | Java decompilation | https://github.com/skylot/jadx/releases |
| **de4dot** | .NET deobfuscation | https://github.com/de4dot/de4dot |
| **OWASP Dependency-Check** | Full CVE scanning | https://github.com/jeremylong/DependencyCheck/releases |

> **Note:** If these tools aren't on PATH, thickhunter prompts you for their location
> or provides manual guidance.

---

## Usage

### Quick Start

```bash
# Point thickhunter at a directory containing the target application
python thickhunter/cli.py /path/to/target/app

# If no directory is provided, you'll be prompted
python thickhunter/cli.py
```

### Main Menu

Once launched, you'll see an interactive menu:

```
===============================================================
  MAIN MENU
===============================================================

[?] Select a module to run:
  > 1. Binary Analysis (PE header, ASLR/DEP/CFG, assembly metadata)
    2. Configuration Analysis (secrets, hardcoded creds, debug artifacts)
    3. Storage & Registry Analysis (local data, sensitive files)
    4. Memory & Process Analysis (live memory, minidumps, strings)
    5. Privilege Escalation Checks (service paths, permissions, IPC)
    6. DLL Hijacking Analysis (search order, missing DLLs, SxS)
    7. Insecure Deserialization Detection (.NET & Java sinks)
    8. Dependency Vulnerability Check (CVEs in third-party libs)
    9. Network Communication Analysis (endpoints, SSL, proxy)
   10. Decompilation Guidance (dnSpy, jadx, obfuscation)
   10. Generate Report
   11. Run All Modules (full assessment)
   12. Exit
```

Pick **11 — Run All Modules** for a full assessment, or run individual modules.

### Workflow Examples

#### Example 1: Full Assessment of a .NET Desktop App

```bash
python thickhunter/cli.py C:\Program Files\MyApp\
```

1. Select **11 — Run All Modules**
2. Binary Analysis → detects ASLR/DEP status, identifies .NET Framework version
3. Decompilation → prompts for dnSpy path, decompiles to `./MyApp_decompiled/`
4. Config Analysis → **automatically** scans decompiled source for hardcoded secrets
5. Deserialization → **automatically** scans decompiled source for `BinaryFormatter` sinks
6. Privesc checks → guides through unquoted service path detection
7. ... remaining modules
8. Generates HTML + Markdown report

#### Example 2: Quick Secret Scan Only

```bash
python thickhunter/cli.py ./my_java_app
```

Select **2 — Configuration Analysis** to scan for hardcoded API keys, passwords,
connection strings in `.properties`, `.xml`, `.yaml` and `.json` files.

---

## Module Reference

### 1. Binary Analysis

Reads PE headers (`.exe`, `.dll`) directly — no decompilation needed.

- **ASLR** — Address Space Layout Randomization (DLL Characteristics 0x40)
- **DEP** — Data Execution Prevention (DLL Characteristics 0x100)
- **CFG** — Control Flow Guard (DLL Characteristics 0x4000)
- **.NET detection** — Scans for `mscorlib`, `System.Runtime`, BSJB metadata
- **Java detection** — Detects ZIP archives with `.class` files or META-INF
- **Packer detection** — Identifies ConfuserEx, Dotfuscator, UPX, Themida, VMProtect, etc.

### 2. Configuration Analysis

Scans text config files for 13+ secret patterns and security weaknesses.

**Detects:**
- Connection strings (.NET `connectionString`, Java `jdbc:`)
- API keys, access tokens, auth tokens
- Passwords (`password=`, `pwd=`, `passwd=`)
- Cryptographic keys (AES, RSA, JWT secrets)
- SSH private keys (inline)
- JNDI/LDAP URLs (Log4Shell indicator)
- Debug flags, tracing enabled, custom errors disabled
- Wildcard CORS origins
- Weak machineKey algorithms (SHA1, MD5, 3DES)

### 3. Storage & Registry Analysis

**Registry (Windows):**
- Suggests common app registry paths (`HKCU\Software\<App>`)
- Guides through Procmon filter setup and Regshot before/after comparison
- AlwaysInstallElevated check

**Local Storage:**
- Scans `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, `%TEMP%`
- Opens SQLite databases, enumerates tables, checks for sensitive columns
- Parses INI files, scans log files for password-like patterns
- Detects PII (SSN, credit card numbers) in storage

### 4. Memory & Process Analysis

Analyses process memory and minidump/crash dump files for sensitive data.

**Process Discovery:**
- Enumerates running processes via `tasklist` (Windows) or `/proc` (Linux)
- Filters by target directory name to find the relevant process
- Interactive PID selection

**Live Memory Reading:**
- **Windows:** Uses `OpenProcess` → `VirtualQueryEx` → `ReadProcessMemory` API via ctypes
  to enumerate readable memory pages (R/W, R/O, W/C) and dump their contents
- **Linux:** Reads `/proc/<pid>/mem` using memory region layout from `/proc/<pid>/maps`
- Capped at 10 MB per process to stay responsive

**String Extraction & Secret Scanning:**
- Extracts ASCII strings (printable chars 0x20–0x7E, min 6 chars)
- Extracts UTF-16LE strings (wide-character strings common in .NET apps)
- Scans against 11 secret patterns:
  - Passwords, API keys, tokens, secrets
  - Connection strings (JDBC, SQL Server, MongoDB, Redis)
  - Cryptographic keys (AES, RSA, private keys)
  - JWT tokens, OAuth secrets, AWS credentials
  - PII (SSN, credit card numbers)
  - Base64-encoded data (≥ 40 chars)

**Minidump Scanning:**
- Discovers `.dmp`, `.mdmp`, `.hdmp`, `.dump`, `.core` files in target directory
- Also checks common crash dump locations (`%TEMP%`, `%LOCALAPPDATA%\CrashDumps`, `/var/crash/`)
- Same string extraction + secret scanning applied to dump files

**Process Dump Guidance:**
- Windows: Task Manager (Details tab → Create dump file), ProcDump (Sysinternals)
- Linux: `gcore`, `gdb`, direct `/proc/<pid>/mem` access
- macOS: `lldb process save-core`

### 5. Privilege Escalation

- **Unquoted Service Paths** — Detection commands for `wmic` and PowerShell
- **Weak File Permissions** — Identifies world-writable files in installation directory
- **AlwaysInstallElevated** — Checks both `HKLM` and `HKCU` registry keys
- **Scheduled Tasks** — Guides through modifiable task detection
- **IPC Abuse** — Named pipes, COM objects, RPC endpoints

### 6. DLL Hijacking

- 70+ known hijackable DLLs reference list
- Procmon-based detection workflow (filters, NAME NOT FOUND identification)
- DLL search order analysis (SafeDllSearchMode)
- SxS / manifest analysis
- .NET-specific: CLR loading, NGEN images, AppDomain.AssemblyResolve

### 7. Insecure Deserialization

**Patterns searched (.NET):**
- `BinaryFormatter.Deserialize`, `SoapFormatter.Deserialize`
- `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`
- `TypeNameHandling` (JSON.NET), `JavaScriptSerializer`
- `ISerializable`, `Serializable` attribute

**Patterns searched (Java):**
- `ObjectInputStream.readObject`, `XMLDecoder`
- `SnakeYAML.load`, `Jackson enableDefaultTyping`
- `Fastjson`, `@JsonTypeInfo` with `CLASS` usage

**Also provides:**
- Known gadget chains (CommonsCollections, TextFormattingRunProperties, etc.)
- ysoserial / ysoserial.net usage examples
- Remediation advice per sink type

### 8. Dependency Check

Parses dependency manifests and checks against a curated CVE database:

| Format | Files Scanned |
|--------|--------------|
| .NET NuGet | `packages.config`, `packages.lock.json`, `.csproj` |
| Maven | `pom.xml` |
| Gradle | `build.gradle`, `build.gradle.kts` |

**Curated CVE coverage includes:** Log4Shell (CVE-2021-44228), Spring4Shell
(CVE-2022-22965), CommonsCollections (CVE-2015-7501), SnakeYAML (CVE-2022-1471),
and 15+ more high-profile vulnerabilities.

For comprehensive scanning, integrates with OWASP Dependency-Check.

### 9. Network Analysis

- **Endpoint discovery** — Scans source/config for hardcoded URLs, JDBC strings,
  LDAP endpoints, JNDI lookups, MongoDB URLs, Redis URLs
- **SSL/TLS validation** — Detects `ServicePointManager.ServerCertificateValidationCallback`
  overrides, `TrustAllCertificates` patterns, `ALLOW_ALL_HOSTNAME_VERIFIER`
- **Proxy awareness** — Guides through Burp Suite setup, Proxifier/ProxyCap for
  non-proxy-aware apps
- **Protocol analysis** — WCF, RMI, CORBA, gRPC detection and analysis tool recommendations

### 10. Decompilation

- **.NET** — Runs dnSpy or ILSpy CLI to extract C# source code
- **Java** — Runs jadx to extract Java source from JAR/WAR/EAR/APK
- **Deobfuscation** — Reference table for 8 .NET obfuscators + 4 Java obfuscators
- **Automatic pipeline** — Decompiled output is stored in `report.metadata["decompiled_dir"]`
  and automatically consumed by Configuration Analysis and Deserialization modules

### 11. Report Generation

Generates two report formats:

**Markdown** (for embedding in documentation or ticketing systems):
```
# 🔬 Thickhunter Pentest Report
**Generated:** 2026-07-04 14:30:00
**Target:** C:\Program Files\MyApp\

## Executive Summary
| Severity | Count |
|----------|-------|
| Critical | 2     |
| High     | 5     |
| Medium   | 3     |
| Low      | 1     |
| **Total** | **11** |

## Configuration Analysis
### [HIGH] Secret: API Key / Token
**Description:** Found in configuration file: ...
**Detail:** Match: api_key = sk-...
**Remediation:** Remove hardcoded secrets. Use environment variables...
```

**HTML** (dark-themed, severity-coded, suitable for client deliverables):

> Findings are color-coded: Critical (red border), High (yellow), Medium (orange),
> Low (blue), Info (gray). Each finding includes title, description, evidence,
> and remediation guidance.

---

## Architecture

```
thickhunter/
├── cli.py                          # Interactive menu-driven CLI (12 options)
├── __init__.py                     # Package metadata (v1.0.0)
├── README.md                       # This file
├── core/
│   ├── colors.py                   # Terminal color output & input helpers
│   ├── utils.py                    # File discovery, tool path detection, platform utils
│   └── reporter.py                 # HTML & Markdown report generator
├── modules/
│   ├── binary_analysis.py          # PE/ELF analysis, ASLR/DEP/CFG, .NET/Java detection
│   ├── config_analysis.py          # 13 secret patterns, debug artifacts, weak crypto
│   ├── storage_analysis.py         # Registry analysis, SQLite scanning, local files
│   ├── memory_analysis.py          # Live memory reading, minidump scanning, string extraction
│   ├── privesc_checks.py           # Unquoted service paths, weak perms, IPC abuse
│   ├── dll_hijacking.py            # 70+ hijackable DLLs, Procmon guidance, SxS
│   ├── deserialization.py          # 26+ sink patterns, ysoserial, gadget chains
│   ├── dependency_check.py         # NuGet/Maven/Gradle parsing + CVE lookup
│   ├── network_analysis.py         # Endpoint/SSL scanning, proxy, protocol analysis
│   └── decompilation.py            # dnSpy/ILSpy/jadx automation + deobfuscation
├── data/
│   ├── common_secrets.json         # 13 regex patterns for hardcoded secrets
│   └── vulnerable_patterns.json    # 14 .NET + 12 Java vulnerable code patterns
└── reports/                        # Output directory for generated reports
```

### Design Principles

- **No external Python dependencies** — pure stdlib, works out of the box
- **Interactive, not automatic** — prompts for human judgment at each step
- **Human-in-the-loop** — pauses for manual tool use (Procmon, Regshot, dnSpy GUI)
- **Comprehensive reporting** — all findings collected into a single report
- **Pipeline automation** — decompilation feeds into scanning modules automatically

---

## OWASP Desktop App Security Top 10 Coverage

thickhunter covers all 10 categories from the OWASP Desktop App Security Top 10:

| ID | Category | thickhunter Module |
|----|----------|-------------------|
| DAS-01 | Insecure Data Storage | Storage Analysis |
| DAS-02 | Insecure Communication | Network Analysis |
| DAS-03 | Insecure Defaults | Configuration Analysis |
| DAS-04 | Insufficient Access Control | Privilege Escalation |
| DAS-05 | Insecure Deserialization | Deserialization Analysis |
| DAS-06 | Insufficient Input Validation | (Covered by code review guidance) |
| DAS-07 | Insufficient Cryptography | Configuration Analysis |
| DAS-08 | Code Quality Weaknesses | Binary Analysis + Decompilation |
| DAS-09 | Configuration Weaknesses | Configuration Analysis |
| DAS-10 | Insufficient Logging & Monitoring | Recommends external tools |

---

## Recommendations for Production Use

1. **Use Run All mode** for comprehensive assessments
2. **Install external tools** (dnSpy, jadx) for automated decompilation
3. **Pair with OWASP Dependency-Check** for complete CVE coverage
4. **Use Procmon and Regshot** alongside the Storage and DLL Hijacking modules
5. **Review findings critically** — automated scanning produces indicators,
   not confirmed vulnerabilities

---

## Limitations

- thickhunter is a **guidance and scanning tool**, not an exploit framework
- Binary decompilation requires **external tools** (dnSpy, jadx)
- Registry and DLL hijacking analysis suggests **manual verification** with
  Sysinternals tools (Procmon, AccessChk)
- File permission checks on Windows require `icacls` or `accesschk` for reliability
- The dependency CVE database is **curated, not exhaustive** — use OWASP
  Dependency-Check for comprehensive coverage

---

## License

thickhunter is provided as an open-source security testing tool.
Use responsibly and only against applications you own or have
explicit permission to test.
