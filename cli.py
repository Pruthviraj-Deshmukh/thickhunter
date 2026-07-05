#!/usr/bin/env python3
"""
thickhunter — Interactive Thick Client Pentesting Tool

Usage:
    python -m thickhunter.cli
    python thickhunter/cli.py [target_directory]

An interactive CLI tool for pentesting thick client / desktop applications
built on .NET and Java platforms.

Features:
  - Binary analysis (PE header inspection, ASLR/DEP/CFG checks)
  - Configuration analysis (secrets, debug artifacts, weak crypto)
  - Storage & registry analysis
  - Privilege escalation checks (unquoted service paths, weak perms)
  - DLL hijacking / side-loading detection
  - Insecure deserialization pattern detection
  - Dependency vulnerability scanning
  - Network communication analysis
  - Decompilation guidance & automation
  - Comprehensive HTML/Markdown report generation
"""

import sys
import os
from pathlib import Path

# Ensure the package is importable when run as a script
_project_root = Path(__file__).resolve().parent.parent
if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

from .core.colors import (
    colorize, info, success, warning, error, critical, heading,
    sub_heading, bullet, prompt_input, prompt_yes_no, prompt_choice,
    confirm_proceed, Colors, USE_COLOR
)
from .core.reporter import Report
from .core.utils import is_windows, generate_timestamp

from .modules.binary_analysis import analyze_binaries
from .modules.config_analysis import scan_configs
from .modules.storage_analysis import analyze_registry, analyze_local_storage
from .modules.privesc_checks import analyze_privilege_escalation
from .modules.dll_hijacking import analyze_dll_hijacking
from .modules.deserialization import analyze_deserialization
from .modules.dependency_check import check_dependencies
from .modules.network_analysis import analyze_network
from .modules.decompilation import decompile_application, deobfuscation_guide
from .modules.memory_analysis import analyze_memory


# ── Banner ─────────────────────────────────────────────────────────

BANNER = r"""
{cyan}{bold}
  _______ _ _    _    _ _   _ _____ _____ _____ ____
 |__   __(_) |  | |  | | | | |_   _|_   _| ____|  _ \
    | |   _| | _| |  | | |_| | | |   | | |  _| | |_) |
    | |  | | |/ / |  |  _  | | |   | | | |___|  _ <
    |_|  |_|   __\____|_| |_| |_|   |_| |_____|_| \_\
{reset}

{cyan}Thick Client Pentesting Framework v1.0.0{reset}
{green}Target: {target}{reset}
"""

MAIN_MENU_ITEMS = [
    "Binary Analysis (PE header, ASLR/DEP/CFG, assembly metadata)",
    "Configuration Analysis (secrets, hardcoded creds, debug artifacts)",
    "Storage & Registry Analysis (local data, sensitive files)",
    "Memory & Process Analysis (live memory, minidumps, strings)",
    "Privilege Escalation Checks (service paths, permissions, IPC)",
    "DLL Hijacking Analysis (search order, missing DLLs, SxS)",
    "Insecure Deserialization Detection (.NET & Java sinks)",
    "Dependency Vulnerability Check (CVEs in third-party libs)",
    "Network Communication Analysis (endpoints, SSL, proxy)",
    "Decompilation Guidance (dnSpy, jadx, obfuscation)",
    "Generate Report",
    "Run All Modules (full assessment)",
    "Exit",
]


def print_banner(target):
    """Display the thickhunter banner."""
    if USE_COLOR:
        banner = BANNER.format(
            cyan=Colors.CYAN,
            bold=Colors.BOLD,
            green=Colors.GREEN,
            reset=Colors.RESET,
            target=target or "Not specified",
        )
    else:
        banner = f"""
  Thickhunter — Thick Client Pentesting Tool  v1.0.0
  Target: {target or "Not specified"}
"""
    print(banner)


def resolve_target():
    """Determine the target directory from CLI args or user input."""
    if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]):
        return os.path.abspath(sys.argv[1])
    if len(sys.argv) > 1 and os.path.isfile(sys.argv[1]):
        return os.path.dirname(os.path.abspath(sys.argv[1]))
    return None


def main():
    """Main entry point for the thickhunter CLI."""
    target = resolve_target()
    report = Report(target=target or "Not specified")

    print_banner(target)

    if not target:
        info("No target directory provided as argument.")
        target = prompt_input("Enter the target application directory path")
        if not target or not os.path.isdir(target):
            error(f"Invalid directory: {target}")
            sys.exit(1)
        target = os.path.abspath(target)
    elif target:
        success(f"Target set to: {target}")

    info("thickhunter is an interactive guide. You will be prompted at each step.")
    info("Results will be collected and compiled into a report at the end.")
    print()

    modules_run = []

    while True:
        heading("Main Menu")
        choice = prompt_choice(
            "Select a module to run",
            MAIN_MENU_ITEMS,
            default=1
        )
        print()

        if choice == MAIN_MENU_ITEMS[0]:       # Binary Analysis
            report = analyze_binaries(target, report)
            modules_run.append("binary_analysis")

        elif choice == MAIN_MENU_ITEMS[1]:     # Configuration Analysis
            report = scan_configs(target, report)
            modules_run.append("config_analysis")

        elif choice == MAIN_MENU_ITEMS[2]:     # Storage & Registry
            report = analyze_registry(report)
            report = analyze_local_storage(target, report)
            modules_run.append("storage_analysis")

        elif choice == MAIN_MENU_ITEMS[3]:     # Memory & Process Analysis
            report = analyze_memory(target, report)
            modules_run.append("memory_analysis")

        elif choice == MAIN_MENU_ITEMS[4]:     # Privesc
            report = analyze_privilege_escalation(target, report)
            modules_run.append("privesc_checks")

        elif choice == MAIN_MENU_ITEMS[5]:     # DLL Hijacking
            report = analyze_dll_hijacking(target, report)
            modules_run.append("dll_hijacking")

        elif choice == MAIN_MENU_ITEMS[6]:     # Deserialization
            report = analyze_deserialization(target, report)
            modules_run.append("deserialization")

        elif choice == MAIN_MENU_ITEMS[7]:     # Dependency Check
            report = check_dependencies(target, report)
            modules_run.append("dependency_check")

        elif choice == MAIN_MENU_ITEMS[8]:     # Network Analysis
            report = analyze_network(target, report)
            modules_run.append("network_analysis")

        elif choice == MAIN_MENU_ITEMS[9]:     # Decompilation
            report = decompile_application(target, report)
            report = deobfuscation_guide(report)
            modules_run.append("decompilation")
            # Auto-chain: if decompilation produced output, offer to scan it
            if report and report.metadata.get("decompiled_dir"):
                auto_scan = prompt_yes_no(
                    "Decompiled source available. Scan it for secrets and deserialization sinks now?",
                    default=True
                )
                if auto_scan:
                    info("Running configuration analysis on decompiled source...")
                    report = scan_configs(target, report)
                    info("Running deserialization analysis on decompiled source...")
                    report = analyze_deserialization(target, report)

        elif choice == MAIN_MENU_ITEMS[10]:    # Generate Report
            _generate_report(report, target, modules_run)

        elif choice == MAIN_MENU_ITEMS[11]:    # Run All
            info("Running all modules sequentially...")
            info("Pipeline: Binary → Decompile → Secrets/Deserialization → Memory → ...")
            confirm_proceed()
            report = analyze_binaries(target, report)
            # Decompile BEFORE config and deserialization so they auto-scan
            report = decompile_application(target, report)
            report = scan_configs(target, report)       # auto-scans decompiled source
            report = analyze_deserialization(target, report)  # auto-scans decompiled source
            report = analyze_memory(target, report)     # Live memory + minidump scanning
            report = analyze_registry(report)
            report = analyze_local_storage(target, report)
            report = analyze_privilege_escalation(target, report)
            report = analyze_dll_hijacking(target, report)
            report = check_dependencies(target, report)
            report = analyze_network(target, report)
            report = deobfuscation_guide(report)
            modules_run = ["all"]
            _generate_report(report, target, modules_run)

        elif choice == MAIN_MENU_ITEMS[12]:    # Exit
            if report.total > 0:
                save = prompt_yes_no("You have findings. Save report before exiting?", default=True)
                if save:
                    _generate_report(report, target, modules_run)
            success("Thank you for using thickhunter. Stay secure!")
            break


def _generate_report(report, target, modules_run):
    """Generate and save the pentest report."""
    heading("Report Generation")

    report.target = target or report.target

    if report.total == 0:
        warning("No findings recorded. The report will be empty.")
        if not prompt_yes_no("Generate report anyway?", default=False):
            return

    # Summary
    sub_heading("Findings Summary")
    for sev in ("critical", "high", "medium", "low", "info"):
        cnt = report.severity_count(sev)
        if cnt:
            col = critical if sev == "critical" else (warning if sev == "high" else info)
            col(f"  {sev.capitalize()}: {cnt}")

    info(f"  Total findings: {report.total}")

    # Report output
    report_dir = prompt_input(
        "Report output directory",
        default=os.path.join(target, "thickhunter_report")
    )

    try:
        md_path, html_path = report.save(report_dir)
        success(f"Reports saved to: {report_dir}")

        # Check for critical findings
        critical_count = report.severity_count("critical")
        if critical_count > 0:
            critical(f"This report contains {critical_count} critical finding(s) — prioritize remediation!")

        # Suggest opening the HTML report
        info("You can open the HTML report in your browser for a formatted view.")

    except Exception as e:
        error(f"Failed to save report: {e}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
        info("Exiting thickhunter. Goodbye!")
        sys.exit(0)
