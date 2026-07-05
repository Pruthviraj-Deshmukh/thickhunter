"""
Configuration Analysis Module
==============================

Scans application configuration files for:
  - Hardcoded credentials, API keys, tokens, secrets
  - Debug / development flags left enabled in production
  - Insecure connection strings
  - Weak cryptographic settings
  - Overly permissive CORS / bindings
  - Custom binary configuration files (.dat, .bin, etc.)
"""

import re
import json
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, search_in_file, load_json_data


# ── .NET config patterns ───────────────────────────────────────────

DOTNET_CONFIG_SENSITIVE_KEYS = [
    "connectionStrings",
    "appSettings",
    "microsoft.services",
    "system.net/mail",
    "system.diagnostics",
    "system.serviceModel",
    "system.identityModel",
    "dataConfiguration",
]

DOTNET_WEAK_CRYPTO = [
    (r'machineKey[^>]*validation=[\"\'](?:SHA1|MD5|3DES)[\"\']', "Weak machineKey algorithm"),
    (r'decryption=[\"\'](?:DES|3DES|AES)[\"\']', "Weak decryption algorithm (use AES-256)"),
    (r'validationKey=\"[A-Z0-9+/]{1,40}[=\"]', "Short validationKey (< 128 chars)"),
]

JAVA_WEAK_CRYPTO = [
    (r'weakhash|MD[245]|SHA-?1(?!"|2)', "Weak hash algorithm"),
    (r'DES/|DESede/|RC[24]/|PBEWithMD5', "Weak encryption algorithm"),
]

DEBUG_PATTERNS = [
    (r'debug\s*=\s*["\']?\s*true\s*["\']?', "Debug mode enabled"),
    (r'<compilation\s+debug\s*=\s*["\']true["\']', "ASP.NET debug compilation"),
    (r'customErrors\s+mode\s*=\s*["\']Off["\']', "Custom errors disabled (stack traces exposed)"),
    (r'<trace\s+enabled\s*=\s*["\']true["\']', "Tracing enabled"),
    (r'displayName\s*=\s*["\']true["\']', "Display name exposed"),
]

ALLOWED_ORIGINS_INSECURE = [
    (r'origins?\s*=\s*["\']\*["\']', "Wildcard CORS origin"),
    (r'Access-Control-Allow-Origin\s*:\s*\*', "Wildcard CORS header"),
    (r'AllowOrigin\s*=\s*["\']\*["\']', "Allow all origins"),
]

SENSITIVE_FILENAMES = {
    ".config": "Configuration file",
    ".xml": "XML configuration",
    ".properties": "Java properties",
    ".yaml": "YAML configuration",
    ".yml": "YAML configuration",
    ".json": "JSON configuration",
    ".env": "Environment variables",
    ".ini": "INI configuration",
    ".cfg": "General configuration",
    "appsettings.json": "ASP.NET Core settings",
    "application.properties": "Spring Boot properties",
    "bootstrap.properties": "Spring Boot bootstrap",
    "log4j.properties": "Log4j configuration",
    "log4j2.xml": "Log4j2 configuration",
    "log4net.config": "Log4net configuration",
    "nlog.config": "NLog configuration",
}

SENSITIVE_FILENAME_PATTERNS = [
    r".*\.config$",
    r".*\.properties$",
    r".*appsettings\..*\.json$",
    r".*application(-[a-z]+)?\.(yml|yaml|properties)$",
    r".*\.env(\.[a-z]+)?$",
    r".*secret.*\.(json|xml|txt)$",
    r".*credential.*\.(json|xml|txt)$",
    r".*connection.*\.(config|json|xml)$",
    r".*nlog\.config$",
    r".*log4j.*\.(xml|properties)$",
    r".*log4net.*\.config$",
    r".*nhibernate.*\.(cfg|xml)$",
    r".*spring.*\.(xml|groovy)$",
    r".*hibernate\.cfg\.xml$",
    r".*server\.xml$",
    r".*tomcat-users\.xml$",
    r".*web\.config$",
]


def _get_relevant_extensions():
    return {".config", ".xml", ".json", ".yaml", ".yml", ".properties",
            ".ini", ".cfg", ".env", ".txt", ".conf", ".dat", ".bin"}


def scan_configs(target_dir, report=None):
    """Scan the target directory for sensitive configuration files.

    If ``report.metadata["decompiled_dir"]`` is set (by the decompilation
    module), that directory is also scanned automatically for secrets.
    """
    heading("Configuration Analysis")

    info(f"Scanning for configuration files in: {target_dir}")
    config_files = []

    # Find by extension in the primary target directory
    exts = _get_relevant_extensions()
    for fp in find_files(target_dir, exts):
        config_files.append(fp)

    # Find by known filenames (non-recursive, top-level)
    for known_name in SENSITIVE_FILENAMES:
        for fp in Path(target_dir).glob(f"**/{known_name}"):
            if fp not in config_files:
                config_files.append(fp)

    # ── Auto-include decompiled source if available ────────────────
    decompiled_dir = None
    if report and report.metadata.get("decompiled_dir"):
        dd = report.metadata["decompiled_dir"]
        if Path(dd).exists():
            decompiled_dir = dd
            success(f"Found decompiled source at: {dd}")
            info("Scanning decompiled source for configuration issues...")
            for fp in find_files(dd, exts):
                if fp not in config_files:
                    config_files.append(fp)
            for known_name in SENSITIVE_FILENAMES:
                for fp in Path(dd).glob(f"**/{known_name}"):
                    if fp not in config_files:
                        config_files.append(fp)

    if not config_files:
        warning("No configuration files found automatically.")
        if decompiled_dir:
            warning(f"Even decompiled source at {decompiled_dir} contains no config files.")
        manual = prompt_yes_no("Would you like to specify a config file path manually?", default=False)
        if manual:
            custom_path = prompt_input("Full path to config file")
            p = Path(custom_path)
            if p.exists():
                config_files.append(p)
            else:
                error("File not found.")
        else:
            info("Skipping configuration analysis.")
            return report

    info(f"Found {len(config_files)} configuration file(s).")
    show_all = prompt_yes_no(f"Show all {len(config_files)} files found?", default=False)
    if show_all:
        for fp in config_files:
            tag = SENSITIVE_FILENAMES.get(fp.name, SENSITIVE_FILENAMES.get(fp.suffix, "Unknown"))
            bullet(f"{fp} [{tag}]")
        print()

    if not prompt_yes_no("Proceed with in-depth configuration scanning?"):
        return report

    # Load common secrets patterns
    secrets_patterns = load_json_data("data/common_secrets.json")
    sec_patterns = [p for p in secrets_patterns.get("patterns", [])]



    for config_file in config_files:
        sub_heading(f"Analysing: {config_file.name}")
        bullet(f"Path: {config_file}")
        rel_size = config_file.stat().st_size
        bullet(f"Size: {rel_size} bytes")

        content = ""
        try:
            content = config_file.read_text(encoding="utf-8", errors="ignore")
        except Exception as e:
            error(f"Cannot read {config_file}: {e}")
            continue

        findings = []

        # 1. Scan for secrets patterns
        for pat_entry in sec_patterns:
            try:
                matches = list(re.finditer(pat_entry["pattern"], content))
                for m in matches:
                    start = max(0, m.start() - 40)
                    end = min(len(content), m.end() + 60)
                    context = content[start:end].replace("\n", " ")
                    findings.append({
                        "type": "Secret",
                        "name": pat_entry["name"],
                        "severity": pat_entry["severity"],
                        "match": m.group(),
                        "context": context.strip(),
                    })
            except re.error:
                pass

        # 2. Scan for debug artifacts
        for pattern, desc in DEBUG_PATTERNS:
            m = re.search(pattern, content, re.IGNORECASE)
            if m:
                findings.append({
                    "type": "Debug Artifact",
                    "name": desc,
                    "severity": "high",
                    "match": m.group(),
                    "context": f"Line near match: {content[max(0, m.start()-30):m.end()+30]}".replace("\n", " "),
                })

        # 3. Scan for insecure CORS / origins
        for pattern, desc in ALLOWED_ORIGINS_INSECURE:
            m = re.search(pattern, content, re.IGNORECASE)
            if m:
                findings.append({
                    "type": "Insecure CORS",
                    "name": desc,
                    "severity": "high",
                    "match": m.group(),
                    "context": f"Line near match: {content[max(0, m.start()-30):m.end()+30]}".replace("\n", " "),
                })

        # 4. Scan for weak cryptography in .NET configs
        if config_file.suffix in (".config", ".xml"):
            for pattern, desc in DOTNET_WEAK_CRYPTO:
                m = re.search(pattern, content, re.IGNORECASE)
                if m:
                    findings.append({
                        "type": "Weak Crypto",
                        "name": desc,
                        "severity": "high",
                        "match": m.group(),
                        "context": f"Line near match: {content[max(0, m.start()-30):m.end()+30]}".replace("\n", " "),
                    })

        # 5. Scan for weak crypto in Java properties
        if config_file.suffix in (".properties", ".yaml", ".yml"):
            for pattern, desc in JAVA_WEAK_CRYPTO:
                m = re.search(pattern, content, re.IGNORECASE)
                if m:
                    findings.append({
                        "type": "Weak Crypto",
                        "name": desc,
                        "severity": "high",
                        "match": m.group(),
                        "context": f"Line near match: {content[max(0, m.start()-30):m.end()+30]}".replace("\n", " "),
                    })

        # 6. Check if it's a web.config / app.config and list all connection strings
        if config_file.name.lower() in ("web.config", "app.config"):
            conn_strings = re.findall(
                r'connectionString\s*=\s*["\']([^"\']+)["\']',
                content, re.IGNORECASE
            )
            if conn_strings:
                warning(f"Found {len(conn_strings)} connection string(s):")
                for i, cs in enumerate(conn_strings, 1):
                    bullet(f"[{i}] {cs[:100]}{'...' if len(cs) > 100 else ''}", indent=1)
                    findings.append({
                        "type": "Connection String",
                        "name": f"Connection string #{i}",
                        "severity": "high",
                        "match": cs[:100],
                        "context": f"Connection string found in {config_file.name}",
                    })

        # Report findings
        if findings:
            warning(f"Found {len(findings)} potential issue(s) in {config_file.name}")
            for f_item in findings:
                sev_color = {
                    "critical": critical, "high": warning,
                    "medium": warning, "low": info,
                    "info": info,
                }.get(f_item["severity"], info)
                sev_color(f"  [{f_item['severity'].upper()}] {f_item['name']}: {f_item['match'][:80]}")
                if f_item.get("context"):
                    bullet(f"Context: {f_item['context'][:120]}", indent=1)

                # Add to report
                if report:
                    report.add_finding(
                        title=f"{f_item['type']}: {f_item['name']}",
                        severity=f_item['severity'],
                        description=f"Found in configuration file: {config_file}",
                        detail=f"Match: {f_item['match'][:200]}\nContext: {f_item['context'][:200]}",
                        remediation={
                            "Secret": "Remove hardcoded secrets. Use environment variables, a secrets manager (e.g., Azure Key Vault, HashiCorp Vault), or encrypted configuration sections.",
                            "Debug Artifact": "Disable debug/trace modes in production. Set debug=\"false\", customErrors=\"On\".",
                            "Insecure CORS": "Replace wildcard origins with specific allowed origins.",
                            "Weak Crypto": "Use strong cryptographic algorithms (AES-256-GCM, SHA-256/384).",
                            "Connection String": "Encrypt connection strings using aspnet_regiis or Data Protection API (DPAPI).",
                        }.get(f_item['type'], "Review and fix this configuration issue."),
                        category="Configuration Analysis",
                        evidence=[f"File: {config_file}", f"Match: {f_item['match'][:200]}"]
                    )
        else:
            success("No obvious configuration issues found in this file.")

        confirm_proceed()
        print()

    return report
