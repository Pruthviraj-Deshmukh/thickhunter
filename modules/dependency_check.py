"""
Dependency Vulnerability Check
===============================

Analyses third-party dependencies used by the thick client application
for known vulnerabilities (CVEs):
  - Scan packages.config, packages.lock.json (.NET)
  - Scan pom.xml, build.gradle, gradle.lockfile (Java)
  - Integration with OWASP Dependency-Check
  - Manual guidance for reviewing vulnerable dependencies
"""

import os
import re
import xml.etree.ElementTree as ET
import json
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, check_tool_available, run_tool


# ── .NET dependency extraction ─────────────────────────────────────

def _parse_packages_config(filepath):
    """Parse NuGet packages.config and return a list of (name, version)."""
    packages = []
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
        for pkg in root.findall(".//package"):
            pkg_id = pkg.get("id", "")
            pkg_ver = pkg.get("version", "")
            if pkg_id:
                packages.append((pkg_id, pkg_ver))
    except Exception:
        pass
    return packages


def _parse_csproj(filepath):
    """Extract NuGet package references from a .csproj file."""
    packages = []
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
        ns = {"ns": "http://schemas.microsoft.com/developer/msbuild/2003"}
        for ref in root.findall(".//ns:PackageReference", ns):
            pkg_id = ref.get("Include", "")
            pkg_ver = ref.get("Version", "")
            if not pkg_ver:
                ver_elem = ref.find("ns:Version", ns)
                if ver_elem is not None:
                    pkg_ver = ver_elem.text or ""
            if pkg_id:
                packages.append((pkg_id, pkg_ver))
    except Exception:
        pass
    return packages


def _parse_packages_lock_json(filepath):
    """Parse packages.lock.json for .NET Core / .NET 5+ projects."""
    packages = []
    try:
        data = json.loads(filepath.read_text(encoding="utf-8"))
        for target_fw, deps in data.get("dependencies", {}).items():
            for pkg_name, pkg_info in deps.items():
                resolved = pkg_info.get("resolved", "")
                if resolved:
                    packages.append((pkg_name, resolved.split("/")[-1] if "/" in resolved else resolved))
    except Exception:
        pass
    return packages


# ── Java dependency extraction ─────────────────────────────────────

def _parse_pom_xml(filepath):
    """Extract dependencies from a Maven pom.xml."""
    packages = []
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
        ns = {"ns": "http://maven.apache.org/POM/4.0.0"}
        for dep in root.findall(".//ns:dependency", ns):
            group_id = dep.findtext("ns:groupId", "", ns)
            artifact_id = dep.findtext("ns:artifactId", "", ns)
            version = dep.findtext("ns:version", "", ns)
            if group_id and artifact_id:
                name = f"{group_id}:{artifact_id}"
                packages.append((name, version))
    except Exception:
        pass
    return packages


def _parse_gradle_build(filepath):
    """Extract dependencies from a Gradle build file (simple pattern)."""
    packages = []
    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
        # Match: implementation 'group:name:version'
        matches = re.findall(
            r"(implementation|api|compile|runtime)\s+['\"]([^:]+):([^:]+):([^'\"]+)['\"]",
            content
        )
        for _, group, artifact, version in matches:
            packages.append((f"{group}:{artifact}", version))
        # Match: compile group: 'group', name: 'name', version: 'version'
        matches2 = re.findall(
            r"compile\s+group:\s*['\"]([^'\"]+)['\"],\s*name:\s*['\"]([^'\"]+)['\"],\s*version:\s*['\"]([^'\"]+)['\"]",
            content
        )
        for group, artifact, version in matches2:
            packages.append((f"{group}:{artifact}", version))
    except Exception:
        pass
    return packages


# ── Known vulnerable dependency database (curated subset) ──────────

KNOWN_VULNERABLE = {
    # .NET
    "log4net": {"cve": "CVE-2018-1285", "max_affected": "2.0.8", "severity": "high"},
    "Newtonsoft.Json": {"cve": "CVE-2024-21907", "max_affected": "13.0.2", "severity": "high"},
    "System.Net.Http": {"cve": "DoS", "max_affected": "4.3.3", "severity": "medium"},
    "EntityFramework": {"cve": "Multiple", "max_affected": "6.4.4", "severity": "medium"},
    "Microsoft.Owin": {"cve": "CVE-2017-8708", "max_affected": "4.0.0", "severity": "high"},
    # Java
    "log4j": {"cve": "CVE-2021-44228 (Log4Shell)", "max_affected": "2.17.1", "severity": "critical"},
    "log4j-core": {"cve": "CVE-2021-44228 (Log4Shell)", "max_affected": "2.17.1", "severity": "critical"},
    "log4j-api": {"cve": "CVE-2021-44832", "max_affected": "2.17.1", "severity": "high"},
    "commons-collections": {"cve": "CVE-2015-7501", "max_affected": "3.2.1", "severity": "critical"},
    "commons-beanutils": {"cve": "CVE-2014-0114", "max_affected": "1.9.2", "severity": "high"},
    "commons-fileupload": {"cve": "CVE-2016-1000031", "max_affected": "1.3.3", "severity": "high"},
    "spring-core": {"cve": "CVE-2022-22965 (Spring4Shell)", "max_affected": "5.3.18", "severity": "critical"},
    "spring-beans": {"cve": "CVE-2022-22965", "max_affected": "5.3.18", "severity": "high"},
    "spring-webmvc": {"cve": "CVE-2016-1000027", "max_affected": "5.3.18", "severity": "high"},
    "hibernate-core": {"cve": "Multiple", "max_affected": "5.6.4", "severity": "high"},
    "jackson-databind": {"cve": "Multiple CVEs", "max_affected": "2.14.2", "severity": "high"},
    "snakeyaml": {"cve": "CVE-2022-1471", "max_affected": "2.0", "severity": "critical"},
    "tomcat-embed-core": {"cve": "Multiple", "max_affected": "9.0.69", "severity": "high"},
    "struts2-core": {"cve": "CVE-2023-41835", "max_affected": "2.5.31", "severity": "critical"},
}


def check_dependencies(target_dir, report=None):
    """Check dependencies for known vulnerabilities."""
    heading("Dependency Vulnerability Check")

    info(f"Scanning for dependency configuration files in: {target_dir}")

    # Find dependency files
    dep_files = []

    # .NET files
    for name in ("packages.config", "packages.lock.json"):
        for fp in find_files(target_dir, None):
            if fp.name == name or fp.name.startswith("packages."):
                dep_files.append(fp)
                break

    # C# project files (contain PackageReference)
    for fp in find_files(target_dir, {".csproj"}):
        dep_files.append(fp)

    # Java files
    for fp in find_files(target_dir, {"pom.xml", "build.gradle", "build.gradle.kts"}):
        dep_files.append(fp)

    if not dep_files:
        warning("No dependency configuration files found automatically.")
        manual = prompt_yes_no("Would you like to specify a dependency file path manually?", default=False)
        if manual:
            custom = prompt_input("Full path to dependency file (pom.xml, packages.config, etc.)")
            p = Path(custom)
            if p.exists():
                dep_files = [p]
            else:
                error("File not found.")

    if not dep_files:
        info("Skipping dependency check.")
        info("Consider using OWASP Dependency-Check: https://owasp.org/www-project-dependency-check/")
        confirm_proceed()
        return report

    # Parse all dependencies
    all_deps = []
    for df in dep_files:
        sub_heading(f"Analyzing: {df.name}")
        if df.name == "packages.config":
            deps = _parse_packages_config(df)
        elif df.suffix == ".csproj":
            deps = _parse_csproj(df)
        elif df.name.endswith("lock.json") or df.name == "packages.lock.json":
            deps = _parse_packages_lock_json(df)
        elif df.name == "pom.xml":
            deps = _parse_pom_xml(df)
        elif df.name in ("build.gradle", "build.gradle.kts"):
            deps = _parse_gradle_build(df)
        else:
            # Fallback: treat as text
            deps = []
            try:
                content = df.read_text(encoding="utf-8", errors="ignore")
                # Generic dependency patterns
                for m in re.finditer(r'["\']([\w.]+(?:/[\w.]+)?):([\w.]+)["\']\s*[=:]\s*["\']([\w.*-]+)["\']', content):
                    all_deps.append((f"{m.group(1)}:{m.group(2)}", m.group(3)))
            except Exception:
                pass

        if deps:
            info(f"Found {len(deps)} dependency/dependencies.")
            for name, version in deps:
                bullet(f"{name} @ {version}")
                all_deps.append((name, version))
        else:
            info("No dependencies found in this file.")

    if not all_deps:
        info("No dependencies extracted.")
        confirm_proceed()
        return report

    # Check against known vulnerable list
    sub_heading("Vulnerability Scan Results")
    vuln_count = 0
    for name, version in all_deps:
        # Check exact match
        vuln_info = KNOWN_VULNERABLE.get(name)
        if not vuln_info:
            # Check partial match (e.g., "log4j" might match "log4j-core")
            for known_name, info_data in KNOWN_VULNERABLE.items():
                if known_name.lower() in name.lower() or name.lower() in known_name.lower():
                    vuln_info = info_data
                    break

        if vuln_info:
            vuln_count += 1
            sev = vuln_info["severity"]
            sev_color = critical if sev == "critical" else (warning if sev == "high" else info)
            sev_color(f"  [{sev.upper()}] {name} @ {version}")
            bullet(f"CVE: {vuln_info['cve']}", indent=1)
            bullet(f"Patched in: {vuln_info['max_affected']}+", indent=1)

            if report:
                report.add_finding(
                    title=f"Vulnerable Dependency: {name}",
                    severity=sev,
                    description=f"{name} @ {version} is vulnerable to {vuln_info['cve']}.",
                    detail=f"Version: {version}\nCVE: {vuln_info['cve']}\nFixed in: {vuln_info['max_affected']}+",
                    remediation=f"Upgrade {name} to version {vuln_info['max_affected']}+.",
                    category="Dependency Vulnerability Check",
                    evidence=[f"Dependency: {name} @ {version}", f"CVE: {vuln_info['cve']}"]
                )
        else:
            success(f"  {name} @ {version} — no known vulns in local DB.")

    if vuln_count == 0:
        success("No known vulnerable dependencies found (based on local database).")

    # Recommend OWASP Dependency-Check for comprehensive scanning
    sub_heading("Recommendation: OWASP Dependency-Check")
    info("For a more comprehensive CVE scan, use OWASP Dependency-Check:")
    bullet("Download: https://github.com/jeremylong/DependencyCheck/releases")
    if any(f.suffix == ".csproj" for f in dep_files):
        bullet("Usage: dependency-check --scan <project> --format HTML --out <report-dir>")
    elif any(f.name == "pom.xml" for f in dep_files):
        bullet("Maven: mvn org.owasp:dependency-check-maven:check")
    elif any(f.name.startswith("build.gradle") for f in dep_files):
        bullet("Gradle: gradle dependencyCheckAnalyze")

    # Check if dependency-check is available
    dep_check = check_tool_available("dependency-check")
    if dep_check:
        run_now = prompt_yes_no("Dependency-Check found. Run it now?", default=False)
        if run_now:
            output_dir = prompt_input("Output directory for report", default=f"{target_dir}/dependency-check-report")
            info("Running OWASP Dependency-Check...")
            result = run_tool(dep_check, [
                "--scan", target_dir,
                "--format", "HTML",
                "--out", output_dir,
                "--noupdate" if prompt_yes_no("Skip NVD update (faster)?", default=True) else "",
            ])
            if result["returncode"] == 0:
                success(f"Dependency-Check completed. Report at: {output_dir}")
            else:
                error(f"Dependency-Check failed: {result['stderr'][:200]}")
                info("Try running without --noupdate, or check connectivity to NVD.")

    confirm_proceed()
    return report
