"""
Storage Analysis Module
========================

Examines local storage mechanisms used by thick client applications:
  - Windows Registry: identifies keys created/read by the application
  - Local SQLite / DB files in AppData, LocalAppData, ProgramData
  - Log files, temp files, cache files
  - Machine-wide vs user-wide storage (information disclosure risks)
"""

import os
import re
import sqlite3
import configparser
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, format_size, is_windows


# ── Registry analysis (Windows only) ───────────────────────────────

def _check_registry_permissions(key_path):
    """Check if a registry key is world-readable (simplified check)."""
    # This is a heuristic guidance check — actual permission verification
    # requires pywin32 or subprocess calls to 'icacls' / 'accesschk'.
    known_writable = [
        r"HKCU\Software",
        r"HKLM\Software",
        r"HKLM\SYSTEM\CurrentControlSet\Services",
    ]
    for known in known_writable:
        if key_path.startswith(known):
            return True
    return False


def _suggest_registry_keys(application_name):
    """Suggest common registry locations for a given app name."""
    suggestions = [
        f"HKCU\\Software\\{application_name}",
        f"HKCU\\Software\\Microsoft\\{application_name}",
        f"HKCU\\Software\\{application_name}\\Settings",
        f"HKLM\\Software\\{application_name}",
        f"HKLM\\Software\\WOW6432Node\\{application_name}",
        f"HKCU\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Storage\\{application_name}",
    ]
    return suggestions


def analyze_registry(report=None):
    """
    Interactive registry analysis for Windows thick clients.
    Provides guidance on what to look for and how to check it.
    """
    sub_heading("Registry Analysis (Windows)")

    if not is_windows():
        warning("Registry analysis is only supported on Windows.")
        info("On Linux/macOS, check for .config, .local/share, or preferences files instead.")
        confirm_proceed()
        return report

    info("The registry is a common location for thick client apps to store:")
    bullet("Connection strings and database paths")
    bullet("API keys, license keys, and activation codes")
    bullet("User preferences and session data")
    bullet("Installation paths and feature configurations")

    app_name = prompt_input("Enter the application name (or known registry key name)", default="MyApp")
    suggestions = _suggest_registry_keys(app_name)

    sub_heading("Suggested Registry Keys to Check")
    for s in suggestions:
        bullet(s)
    print()

    info("Recommended tools for registry analysis:")
    print_table([
        ("Regedit", "Windows built-in registry editor (regedit.exe)"),
        ("Procmon", "Sysinternals Process Monitor — filter by 'RegSetValue' operations"),
        ("Regshot", "Take before/after snapshots to identify changes"),
        ("AccessChk", "Check permission on registry keys (Sysinternals)"),
        ("PowerShell", "Get-ChildItem -Path Registry::\\HKCU\\Software\\<App> -Recurse"),
    ], headers=["Tool", "Usage"])

    manual_check = prompt_yes_no("Would you like to check a specific registry key manually?")
    if manual_check:
        key_path = prompt_input(
            "Full registry key path (e.g., HKCU\\Software\\MyApp\\Settings)"
        )
        bullet(f"Manual check requested for: {key_path}")
        info("Use regedit (Win+R -> regedit) to navigate to this key and inspect values.")

        if report:
            report.add_finding(
                title=f"Registry Key to Review: {key_path}",
                severity="medium",
                description=f"Registry key identified for manual review.",
                detail=f"Path: {key_path}",
                remediation="Check for hardcoded secrets, connection strings, or sensitive configuration in this key.",
                category="Storage Analysis - Registry",
                evidence=[f"Registry Path: {key_path}"]
            )
    else:
        info("Tip: Use Regshot to take a before/after snapshot:")
        bullet("1. Install Regshot (https://regshot.com)")
        bullet("2. Take a '1st shot' before launching the app")
        bullet("3. Use the app normally, then close it")
        bullet("4. Take a '2nd shot' and compare")

    confirm_proceed()
    return report


# ── Local file storage analysis ────────────────────────────────────

def _get_common_storage_dirs():
    """Return commonly used local storage directories."""
    dirs = []
    env_map = {
        "APPDATA": os.environ.get("APPDATA"),
        "LOCALAPPDATA": os.environ.get("LOCALAPPDATA"),
        "PROGRAMDATA": os.environ.get("PROGRAMDATA"),
        "USERPROFILE": os.environ.get("USERPROFILE"),
        "TEMP": os.environ.get("TEMP"),
        "TMP": os.environ.get("TMP"),
        "HOME": os.environ.get("HOME"),
        "XDG_CONFIG_HOME": os.environ.get("XDG_CONFIG_HOME"),
        "XDG_DATA_HOME": os.environ.get("XDG_DATA_HOME"),
    }
    for name, val in env_map.items():
        if val:
            dirs.append((name, Path(val)))
    return dirs


STORAGE_FILE_EXTS = {
    ".db": "SQLite Database",
    ".sqlite": "SQLite Database",
    ".sqlite3": "SQLite Database",
    ".sdf": "SQL Compact Database",
    ".dat": "Data file",
    ".bin": "Binary data",
    ".log": "Log file",
    ".txt": "Text/log file",
    ".cache": "Cache file",
    ".xml": "XML data",
    ".json": "JSON data",
    ".cfg": "Configuration data",
    ".ini": "INI configuration",
    ".db3": "SQLite Database",
    ".edb": "Exchange / ESE Database",
    ".mdb": "Access Database",
    ".accdb": "Access Database",
}


def analyze_local_storage(target_dir, report=None):
    """
    Analyse local storage directories for data files created or used
    by the target application.
    """
    sub_heading("Local Storage Analysis")

    info("Thick client apps often store sensitive data in:")
    for name, _ in _get_common_storage_dirs():
        bullet(f"{name}")

    storage_root = prompt_input(
        "Enter a directory to scan for storage files (or the app install directory)",
        default=target_dir
    )
    scan_path = Path(storage_root)
    if not scan_path.exists():
        warning(f"Path does not exist: {storage_root}")
        alt = prompt_yes_no("Try scanning common storage directories instead?")
        if not alt:
            return report
        # Fallback: scan common storage dirs
        for name, sp in _get_common_storage_dirs():
            if sp.exists():
                _scan_data_files(sp, name, report)
        return report

    # Scan recursively for storage files
    _scan_data_files(scan_path, "specified directory", report)
    return report


def _scan_data_files(scan_path, label, report):
    """Scan a directory for interesting data files and analyse them."""
    info(f"Scanning {label}: {scan_path}")
    data_files = []
    for ext, desc in STORAGE_FILE_EXTS.items():
        for fp in find_files(scan_path, {ext}):
            data_files.append((fp, desc))

    # Also find log files
    for fp in find_files(scan_path, {".log", ".txt"}):
        # Only include logs with meaningful size
        if fp.stat().st_size > 0:
            data_files.append((fp, "Log/Text file"))

    if not data_files:
        success("No common data storage files found.")
        return

    # Deduplicate
    seen = set()
    unique_files = []
    for fp, desc in data_files:
        if str(fp) not in seen:
            seen.add(str(fp))
            unique_files.append((fp, desc))

    warning(f"Found {len(unique_files)} data storage file(s).")
    info("Review the following files for sensitive data:")
    for fp, desc in unique_files:
        size = format_size(fp.stat().st_size)
        bullet(f"{fp} [{desc}, {size}]")

    if not prompt_yes_no("Attempt to scan these files for sensitive patterns?"):
        return

    # Scan for common sensitive patterns
    sensitive_patterns = [
        (r"(?i)(password|passwd|pwd)\s*[=:]\s*\S+", "Password-like value"),
        (r"(?i)(secret|token|apikey|api[_-]?key)\s*[=:]\s*\S+", "Secret/Token"),
        (r"(?i)(connection\s*string|conn_str|jdbc:|sqlserver)", "Connection string"),
        (r"(?i)(ssn|social[_-]?security|credit[_-]?card|cc[_-]?num|pan\b)", "PII/Card data"),
        (r"(?i)(encrypt(ion)?_?key|private[_-]?key|rsa[_-]?key)", "Crypto key"),
        (r"[A-Za-z0-9+/]{40,}={0,2}", "Base64 encoded data (potential secret)"),
    ]

    for fp, desc in unique_files:
        if fp.suffix in (".db", ".sqlite", ".sqlite3", ".db3", ".mdb", ".accdb"):
            # Try to read as SQLite
            _check_sqlite_file(fp, report)
        elif fp.suffix == ".ini":
            _check_ini_file(fp, report)
        else:
            # Generic text scan
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
                for pattern, label in sensitive_patterns:
                    m = re.search(pattern, text)
                    if m:
                        context = text[max(0, m.start()-40):m.end()+40].replace("\n", " ")
                        warning(f"  Potential {label} in {fp.name}")
                        bullet(f"Match: {m.group()[:100]}", indent=1)
                        bullet(f"Context: ...{context[:120]}...", indent=1)
                        if report:
                            report.add_finding(
                                title=f"{label} in Storage File",
                                severity="high",
                                description=f"Sensitive data pattern found in {fp}.",
                                detail=f"Pattern: {label}\nMatch: {m.group()[:200]}\nContext: {context[:200]}",
                                remediation="Remove sensitive data from local storage. Use DPAPI or a secure credential store instead.",
                                category="Storage Analysis - Local Files",
                                evidence=[f"File: {fp}", f"Match: {m.group()[:200]}"]
                            )
            except (UnicodeDecodeError, PermissionError):
                if fp.stat().st_size > 0 and fp.suffix in (".dat", ".bin"):
                    warning(f"  Binary data file: {fp} — use a hex editor to inspect manually.")
        print()

    confirm_proceed()


def _check_sqlite_file(fp, report):
    """Attempt to open a SQLite database and enumerate tables/content."""
    try:
        conn = sqlite3.connect(str(fp))
        cursor = conn.cursor()
        cursor.execute("SELECT name, sql FROM sqlite_master WHERE type='table';")
        tables = cursor.fetchall()
        if tables:
            warning(f"  SQLite database contains {len(tables)} table(s):")
            for name, schema in tables:
                bullet(f"Table: {name}", indent=1)
                if schema:
                    bullet(f"  Schema: {schema[:120]}", indent=2)
                # Check first few rows
                try:
                    cursor.execute(f"SELECT * FROM \"{name}\" LIMIT 3;")
                    rows = cursor.fetchall()
                    col_names = [desc[0] for desc in cursor.description]
                    if rows:
                        for row in rows:
                            for col, val in zip(col_names, row):
                                if val and isinstance(val, str) and len(val) > 3:
                                    # Check for sensitive column names
                                    if any(k in col.lower() for k in ("pass", "secret", "token", "key", "credential")):
                                        warning(f"    [{col}]: {str(val)[:80]} (SENSITIVE!)")
                        bullet(f"  (First {len(rows)} row(s) shown)", indent=1)
                except Exception:
                    pass
                if report:
                    for name, _ in tables:
                        report.add_finding(
                            title=f"SQLite Table: {name}",
                            severity="info",
                            description=f"Table found in local database: {fp}",
                            detail=f"Table: {name}\nDatabase: {fp}",
                            remediation="Review table contents for stored sensitive data.",
                            category="Storage Analysis - SQLite",
                            evidence=[f"Database: {fp}", f"Table: {name}"]
                        )
        else:
            info(f"  SQLite database has no user tables (may be empty or system-only).")
        conn.close()
    except sqlite3.Error as e:
        warning(f"  Could not open SQLite DB: {e}")
    except Exception as e:
        warning(f"  Error reading {fp}: {e}")


def _check_ini_file(fp, report):
    """Parse an INI file and check for sensitive sections."""
    try:
        config = configparser.ConfigParser()
        config.read(str(fp))
        sensitive_sections = [s for s in config.sections()
                              if any(k in s.lower() for k in ("credential", "secret", "secure", "password", "database"))]
        if sensitive_sections:
            warning(f"  Potentially sensitive sections in {fp.name}:")
            for sec in sensitive_sections:
                bullet(f"[{sec}]", indent=1)
                for key, val in config[sec].items():
                    bullet(f"  {key} = {val[:60]}", indent=2)
                    if report:
                        report.add_finding(
                            title=f"Sensitive INI Section: [{sec}]",
                            severity="high",
                            description=f"Sensitive configuration found in {fp}.",
                            detail=f"Section: [{sec}]\nKey: {key} = {val[:80]}",
                            remediation="Remove sensitive data from INI files. Encrypt or use a protected storage mechanism.",
                            category="Storage Analysis - INI Files",
                            evidence=[f"File: {fp}", f"Section: [{sec}]", f"{key} = {val[:80]}"]
                        )
    except Exception:
        pass
