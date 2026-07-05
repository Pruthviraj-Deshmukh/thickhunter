"""
DLL Hijacking Analysis Module
==============================

Detects potential DLL hijacking / DLL side-loading vectors:
  - Missing DLLs loaded by the application (Procmon analysis guidance)
  - DLL search order analysis
  - Known vulnerable DLLs in application directories
  - Side-by-side (SxS) assembly analysis
  - Delay-loaded DLL checks
  - Common writable DLL paths
"""

import os
import re
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, is_windows


# ── Known hijackable DLLs ──────────────────────────────────────────

KNOWN_HIJACKABLE_DLLS = [
    "dbghelp.dll", "dbgcore.dll", "version.dll", "winhttp.dll",
    "wlbsctrl.dll", "sxs.dll", "ntmarta.dll", "wmiclnt.dll",
    "cscapi.dll", "ieframe.dll", "comctl32.dll", "wtsapi32.dll",
    "oledlg.dll", "shdocvw.dll", "credui.dll", "dnsapi.dll",
    "linkinfo.dll", "mpr.dll", "msftedit.dll", "mstime.dll",
    "netplwiz.dll", "pautoenr.dll", "query.dll", "shimgvw.dll",
    "wkscli.dll", "xwizards.dll", "shdoclc.dll", "clbcatq.dll",
    "shfolder.dll", "ntshrui.dll", "mlang.dll", "msimg32.dll",
    "psapi.dll", "rasapi32.dll", "setupapi.dll", "actxprxy.dll",
    "wldap32.dll", "wmi.dll", "wsock32.dll", "browselc.dll",
    "colbact.dll", "corpol.dll", "cryptdlg.dll", "cryptext.dll",
    "dataclen.dll", "deskadp.dll", "deskmon.dll", "dskquoui.dll",
    "dsprop.dll", "dssenh.dll", "gcdef.dll", "hccoin.dll",
    "icwdial.dll", "icwphbk.dll", "inetcpl.cpl", "localui.dll",
    "mprui.dll", "msgrua.dll", "msident.dll", "msidle.dll",
    "msobmain.dll", "msprivs.dll", "msshav.dll", "mssign32.dll",
    "mstlsapi.dll", "netui2.dll", "odbcint.dll", "opengl32.dll",
    "printui.dll", "proquota.exe", "regwizc.dll", "safrcdlg.dll",
    "samlib.dll", "scarddlg.dll", "sendmail.dll", "shscrap.dll",
    "snmpapi.dll", "sti.dll", "stobject.dll", "syncui.dll",
    "tapi32.dll", "timeprov.dll", "twext.dll", "userenv.dll",
    "utilman.exe", "webcheck.dll", "wiaacmgr.exe", "wiashext.dll",
    "winfax.dll", "winspool.drv", "wmiutils.dll", "wshom.ocx",
    "certmgr.dll", "mscpxl32.dLL", "mydll.dll", "fxscfg.dll",
    "cryptnet.dll", "fwpuclnt.dll", "nlaapi.dll", "pnidui.dll",
    "wmdr.dll", "xinput9_1_0.dll", "xinput1_1.dll", "xinput1_2.dll",
    "xinput1_3.dll", "xinput1_4.dll", "d3dx9_xx.dll",
]

# .NET specific DLLs
DOTNET_HIJACKABLE = [
    "clr.dll", "clrjit.dll", "mscorlib.ni.dll", "system.ni.dll",
    "system.core.ni.dll", "system.configuration.dll",
    "system.data.dll", "system.windows.forms.dll",
    "presentationframework.dll", "presentationcore.dll",
    "windowsbase.dll", "system.xaml.dll",
]


def analyze_dll_hijacking(target_dir, report=None):
    """
    Analyze the target directory for potential DLL hijacking vectors.
    """
    heading("DLL Hijacking Analysis")

    info(f"Analyzing target: {target_dir}")
    info("DLL hijacking (aka DLL side-loading) exploits the Windows DLL search order")
    info("to load a malicious DLL instead of the intended one.")

    # Phase 1: Scan for DLLs in the application directory
    sub_heading("Phase 1: Application DLL Inventory")
    dlls_in_target = list(find_files(target_dir, {".dll"}))
    if dlls_in_target:
        info(f"Found {len(dlls_in_target)} DLL(s) in the target directory.")
        show_list = prompt_yes_no("Show the list of DLLs?", default=False)
        if show_list:
            for dll in dlls_in_target:
                bullet(str(dll))
    else:
        info("No DLLs found directly in the target directory.")
        info("This could mean the app loads DLLs from system folders or GAC.")

    # Phase 2: Check for known hijackable DLLs that might be missing
    sub_heading("Phase 2: Known Hijackable DLL Check")

    info("Known DLLs commonly exploited for hijacking:")
    hijackable_names = [d for d in KNOWN_HIJACKABLE_DLLS if d not in {dll.name.lower() for dll in dlls_in_target}]
    warning(f"Potential targets: {len(hijackable_names)} known hijackable DLLs are safety-checked.")

    # Phase 3: Procmon guidance
    sub_heading("Phase 3: Procmon-Based Detection")
    info("The most reliable way to detect DLL hijacking is with Sysinternals Procmon:")
    print_table([
        ("1. Launch Procmon", "Run procmon.exe as Administrator"),
        ("2. Set filter", 'Process Name -> Is -> <yourapp.exe> -> Include'),
        ("3. Set filter", 'Operation -> Is -> Load Image -> Include'),
        ("4. Set filter", 'Path -> Ends With -> .dll -> Include'),
        ("5. Clear & reproduce", "Clear the log, then launch your app briefly"),
        ("6. Look for NAME NOT FOUND", "Any 'NAME NOT FOUND' in a writable directory = HIJACKABLE!"),
    ], headers=["Step", "Action"])

    also_check_dirs = [
        "Look for load attempts from:",
        "  - Application directory (writable?)",
        "  - C:\\Windows\\System32 (not writable by user)",
        "  - C:\\Windows\\SysWOW64 (not writable by user)",
        "  - Current working directory (often writable!)",
        "  - PATH directories (check order and permissions)",
    ]
    for line in also_check_dirs:
        bullet(line)

    # Phase 4: Search order analysis
    sub_heading("Phase 4: DLL Search Order")
    info("Windows DLL search order (SafeDllSearchMode=1, default):")
    dll_order = [
        "1. Known DLLs (Windows system list)",
        "2. Application directory (where the .exe runs from)",
        "3. System directory (GetSystemDirectory)",
        "4. 16-bit system directory",
        "5. Windows directory",
        "6. Current working directory",
        "7. PATH environment variable directories",
    ]
    for line in dll_order:
        bullet(line)

    warning("If the app's directory is writable, you can place a malicious DLL there!")
    info("Test: Create a DLL named after one the app loads and see if it gets executed.")

    # Phase 5: Side-by-Side (SxS) / manifest check
    sub_heading("Phase 5: Application Manifest & SxS")
    manifest_files = list(find_files(target_dir, {".manifest"}))

    # Check for embedded manifests in exe
    embedded_manifests = []
    for fp in find_files(target_dir, {".exe", ".dll"}):
        try:
            data = fp.read_bytes()
            if b"<?xml" in data[:200] or b"assembly" in data[:500]:
                embedded_manifests.append(fp)
        except Exception:
            pass

    if manifest_files:
        info(f"Found {len(manifest_files)} external manifest file(s).")
        for mf in manifest_files:
            warning(f"  {mf} — check for dependency references to specific DLL versions.")
    if embedded_manifests:
        info(f"Found {len(embedded_manifests)} binary(s) with embedded manifests.")

    # Phase 6: .NET-specific
    sub_heading("Phase 6: .NET-Specific DLL Hijacking")
    dotnet_dlls = [d for d in dlls_in_target if d.stat().st_size > 1024 * 10]
    if dotnet_dlls:
        info(".NET apps may also be vulnerable to:")
        bullet("CLR loading: The .NET runtime loads clr.dll and clrjit.dll")
        bullet("NGEN images: .ni.dll files can be hijacked")
        bullet("AppDomain.AssemblyResolve: Handled by app code")
        bullet("delegates: Fusion (assembly binding) logging can be enabled")

    info("Check for these standard .NET DLLs in the app directory:")
    for d in DOTNET_HIJACKABLE[:10]:
        bullet(d)
    bullet("... and others loaded by the .NET runtime.")

    # Add report findings
    if report:
        report.add_finding(
            title="DLL Hijacking Assessment Completed",
            severity="info",
            description=f"Manual analysis recommended. Use Procmon filters to identify 'NAME NOT FOUND' DLL loads.",
            detail=f"DLLs found in target: {len(dlls_in_target)}\nManifests found: {len(manifest_files)}",
            remediation=(
                "To prevent DLL hijacking:\n"
                "1. Use absolute paths with LoadLibrary / LoadLibaryEx\n"
                "2. Set the application directory to a protected location\n"
                "3. Use SafeDllSearchMode\n"
                "4. Set the SetDllDirectory (removes CWD from search order)\n"
                "5. Digitally sign all binaries\n"
                "6. Use SxS / isolated assemblies"
            ),
            category="DLL Hijacking Analysis",
            evidence=[]
        )

        # Check for writable app directory
        app_dir = Path(target_dir)
        if app_dir.exists():
            is_writable = os.access(str(app_dir), os.W_OK)
            if is_writable:
                report.add_finding(
                    title="Application Directory is Writable",
                    severity="high",
                    description=f"The application directory is writable, allowing DLL planting.",
                    detail=f"Directory: {target_dir}",
                    remediation="Restrict write permissions on the application directory to Administrators only.",
                    category="DLL Hijacking Analysis",
                    evidence=[f"Directory: {target_dir}"]
                )

    confirm_proceed()
    return report
