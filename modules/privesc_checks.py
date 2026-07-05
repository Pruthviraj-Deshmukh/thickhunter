"""
Privilege Escalation Checks
============================

Scans the target application and system for common privilege escalation
vectors in desktop applications:
  - Unquoted service paths
  - Weak file/directory permissions
  - Insecure service permissions
  - PATH hijacking / weak DLL search order
  - AlwaysInstallElevated registry key
  - Modifiable scheduled tasks
"""

import os
import re
import stat
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, is_windows, run_tool, check_tool_available


# ── Unquoted Service Paths ─────────────────────────────────────────

def _check_unquoted_service_paths_manually(report=None):
    """
    Guide the user through checking for unquoted service paths manually
    when automated tooling is not available.
    """
    sub_heading("Unquoted Service Path Detection")

    info("Unquoted service paths are a classic privilege escalation vector.")
    info("If a service binary path contains spaces and is not quoted, Windows")
    info("will try to execute each space-delimited token as a potential executable.")

    print()
    info("Manual check (run in command prompt as administrator):")
    print_table([
        ("Check Services", 'wmic service get name,displayname,pathname,startmode | findstr /i "Auto"'),
        ("Find unquoted paths", 'wmic service get name,pathname | findstr /i /v ""C:\\\\"'),
        ("PowerShell scan", 'Get-CimInstance -ClassName Win32_Service | Where-Object { $_.PathName -notlike \'\"*\' -and $_.PathName -like \'* *\' } | Select-Object Name, PathName'),
        ("Sysinternals", "Use 'accesschk.exe' to check permissions on service binaries"),
        ("PowerUp", "Import-Module PowerUp; Get-UnquotedService"),
    ], headers=["Check", "Command"])

    info("Key folders to check for writable paths:")
    bullet("C:\\Program Files\\<App>\\")
    bullet("C:\\Program Files (x86)\\<App>\\")
    bullet("C:\\ProgramData\\<App>\\")

    manual_path = prompt_input(
        "Enter a service binary path to check (or blank to skip)",
        default=""
    )
    if manual_path:
        p = Path(manual_path)
        if " " in manual_path and not manual_path.startswith('"'):
            critical(f"Path is UNQUOTED: {manual_path}")
            if report:
                report.add_finding(
                    title=f"Unquoted Service Path",
                    severity="high",
                    description=f"Service binary path contains spaces and is not quoted.",
                    detail=f"Path: {manual_path}",
                    remediation="Wrap the path in double quotes: \"{manual_path}\"",
                    category="Privilege Escalation - Unquoted Service Path",
                    evidence=[f"Service Path: {manual_path}"]
                )
        else:
            success("Path appears to be properly quoted.")
    else:
        info("Run the commands above to scan for unquoted service paths.")

    confirm_proceed()
    return report


# ── File Permission Analysis ───────────────────────────────────────

def _check_file_permissions(dir_path, recursive=True):
    """
    Check if any files/subdirectories in *dir_path* have weak permissions
    that allow modification by unprivileged users.

    Note: On Windows, reliable ACL checking requires `icacls` or Sysinternals
    `accesschk`. This function uses a simple heuristic based on owner checks
    and may need manual verification.
    """
    weak_items = []
    try:
        root = Path(dir_path)
        if not root.exists():
            return weak_items

        if recursive:
            iterator = root.rglob("*")
        else:
            iterator = root.glob("*")

        for item in iterator:
            try:
                if os.access(str(item), os.W_OK):
                    st = item.stat()
                    # Unix: check 'other' write bit
                    if st.st_mode & stat.S_IWOTH:
                        weak_items.append(item)
            except (PermissionError, OSError):
                pass
    except PermissionError:
        pass
    return weak_items


def analyze_writable_paths(target_dir, report=None):
    """Check for writable paths in the installation directory."""
    sub_heading("Writable Path Detection")

    info("Checking if files/subdirectories under the target are world-writable...")

    # Check installation directory
    install_dir = Path(target_dir)
    if install_dir.exists():
        weak = _check_file_permissions(target_dir)
        if weak:
            warning(f"Found {len(weak)} file(s)/dir(s) with potentially weak permissions:")
            for item in weak[:20]:
                bullet(f"{item}")
            if len(weak) > 20:
                bullet(f"... and {len(weak) - 20} more.")
            if report:
                report.add_finding(
                    title=f"Weak File Permissions in {install_dir.name}",
                    severity="high",
                    description=f"{len(weak)} files/directories have weak permissions allowing modification.",
                    detail=f"Directory: {target_dir}\nCount: {len(weak)}",
                    remediation="Restrict write permissions to Administrators and SYSTEM only.",
                    category="Privilege Escalation - Weak Permissions",
                    evidence=[f"Directory: {target_dir}"] + [str(w)[:150] for w in weak[:20]]
                )
        else:
            success("No obviously writable files found in the installation directory.")
    else:
        warning(f"Directory does not exist: {target_dir}")

    # Suggest checking additional locations
    info("Also check these locations for weak permissions (can be used for DLL hijacking):")
    if is_windows():
        bullet("%TEMP% — User temp directory")
        bullet("%APPDATA% — User app data directory")
        bullet("%LOCALAPPDATA% — Local app data directory")
        bullet("%PROGRAMDATA% — Shared program data")
        bullet("C:\\Users\\Public — Public user directory")
    else:
        bullet("/tmp — Temporary files")
        bullet("~/.cache — User cache directory")
        bullet("/var/tmp — Persisted temp files")

    confirm_proceed()
    return report


# ── AlwaysInstallElevated Check ────────────────────────────────────

def _check_always_install_elevated(report=None):
    """Check if AlwaysInstallElevated is set (Windows only)."""
    sub_heading("AlwaysInstallElevated Check")

    if not is_windows():
        info("AlwaysInstallElevated is a Windows-specific check. Skipping.")
        confirm_proceed()
        return report

    info("AlwaysInstallElevated allows any user to install MSI packages with SYSTEM privileges.")
    info("Check the following registry keys:")
    bullet(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated")
    bullet(r"HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated")
    info("If both are set to 1 (DWORD), the system is vulnerable.")

    manual_check = prompt_yes_no("Check these registry keys now? (reg query)")
    if manual_check:
        import subprocess as sp
        keys = [
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer",
            r"HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer",
        ]
        for key in keys:
            try:
                result = sp.run(
                    ["reg", "query", key, "/v", "AlwaysInstallElevated"],
                    capture_output=True, text=True, timeout=10
                )
                if "0x1" in result.stdout:
                    critical(f"ALWAYSINSTALLELEVATED ENABLED in {key}")
                    if report:
                        report.add_finding(
                            title="AlwaysInstallElevated Enabled",
                            severity="critical",
                            description="The AlwaysInstallElevated policy allows any user to install MSI packages with SYSTEM privileges.",
                            detail=f"Registry key: {key}\\AlwaysInstallElevated = 1 (DWORD)",
                            remediation="Set both registry keys to 0 (DWORD) or delete them via Group Policy.",
                            category="Privilege Escalation - AlwaysInstallElevated",
                            evidence=[f"Key: {key}"]
                        )
                elif "0x0" in result.stdout:
                    success(f"AlwaysInstallElevated is DISABLED in {key}")
                else:
                    warning(f"Key not found (default = disabled): {key}")
            except Exception as e:
                warning(f"Cannot query registry: {e}")
    else:
        info("Use the following command to check manually:")
        bullet('reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated')
        bullet('reg query HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated')

    confirm_proceed()
    return report


# ── Scheduled Tasks ────────────────────────────────────────────────

def _check_scheduled_tasks(report=None):
    """Guide the user to check for modifiable scheduled tasks."""
    sub_heading("Scheduled Task Analysis")

    info("Modifiable scheduled tasks can be used for privilege escalation.")
    info("Check if any tasks run with elevated privileges and can be modified by non-admin users.")

    print_table([
        ("List all tasks", 'schtasks /query /fo LIST /v'),
        ("Check modifiable tasks", 'icacls C:\\Windows\\System32\\Tasks\\<taskname>'),
        ("PowerShell (modifiable)", 'Get-ScheduledTask | Where-Object { $_.Principal.UserId -eq "SYSTEM" -or $_.Principal.LogonType -eq "ServiceAccount" } | Format-Table -AutoSize'),
        ("PrivescCheck (GitHub)", "Use PrivescCheck.ps1 for comprehensive checks"),
    ], headers=["Check", "Command"])

    info("Key indicators of modifiable tasks:")
    bullet("Task runs as SYSTEM or high-integrity account")
    bullet("Task binary path is modifiable by user")
    bullet("Task can be triggered by user (on logon, on event, etc.)")

    manual_task = prompt_input("Enter a task path to check (or blank to skip)", default="")
    if manual_task:
        if report:
            report.add_finding(
                title=f"Scheduled Task Review: {manual_task}",
                severity="medium",
                description="Scheduled task identified for review — check if it can be modified by unprivileged users.",
                detail=f"Task path: {manual_task}",
                remediation="Restrict task modification permissions to Administrators only.",
                category="Privilege Escalation - Scheduled Tasks",
                evidence=[f"Task: {manual_task}"]
            )
        info(f"Run: icacls \"{manual_task}\" to check permissions.")

    confirm_proceed()
    return report


# ── Token / Named Pipe Analysis ────────────────────────────────────

def _check_ipc_abuse(report=None):
    """Guide the user through checking for exposed IPC mechanisms."""
    sub_heading("IPC Abuse Potential")

    info("Thick client apps often use Named Pipes, COM, or RPC for inter-process communication.")
    info("These can be abused if accessible to unprivileged processes.")

    print_table([
        ("Named Pipes", 'pipelist.exe (Sysinternals) or [System.IO.Directory]::GetFiles("\\\\.\\pipe\\")'),
        ("COM Objects", "OLE/COM Object Viewer (dcomcnfg.exe) — look for accessible objects"),
        ("RPC Endpoints", "RPCView (GitHub: silverf0x/RPCView) to enumerate RPC interfaces"),
        ("ALPC Ports", "Use Process Hacker to view ALPC handles"),
    ], headers=["IPC Type", "Check Method"])

    if report:
        report.add_finding(
            title="IPC Abuse Potential",
            severity="info",
            description="Thick client may use Named Pipes, COM, or RPC — check if accessible to low-privilege users.",
            detail="Named pipes and COM objects may be accessible cross-session or cross-integrity level.",
            remediation="Apply ACLs to named pipes and COM objects. Use integrity levels to restrict access.",
            category="Privilege Escalation - IPC Abuse",
            evidence=[]
        )

    confirm_proceed()
    return report


# ── Main entry point ───────────────────────────────────────────────

def analyze_privilege_escalation(target_dir, report=None):
    """Run all privilege escalation checks."""
    heading("Privilege Escalation Analysis")

    info(f"Target directory: {target_dir}")

    report = _check_unquoted_service_paths_manually(report)
    report = analyze_writable_paths(target_dir, report)
    report = _check_always_install_elevated(report)
    report = _check_scheduled_tasks(report)
    report = _check_ipc_abuse(report)

    # Summary of tools for comprehensive checks
    sub_heading("Recommended Tools for Full Privesc Audit")
    tools = [
        ("WinPEAS", "https://github.com/carlospolop/PEASS-ng", "Comprehensive Windows privilege escalation enumeration"),
        ("PowerUp", "https://github.com/PowerShellMafia/PowerSploit/tree/master/Privesc", "PowerShell-based privesc checks"),
        ("PrivescCheck", "https://github.com/itm4n/PrivescCheck", "Another PowerShell privesc enumerator"),
        ("BeRoot", "https://github.com/AlessandroZ/BeRoot", "Privilege escalation project for Windows"),
        ("Linux PE", "https://github.com/carlospolop/PEASS-ng", "LinPEAS for Linux desktop apps"),
    ]
    print_table([
        (t[0], t[2], t[1]) for t in tools
    ], headers=["Tool", "Description", "URL"])

    confirm_proceed()
    return report
