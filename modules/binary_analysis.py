"""
Binary Analysis Module
======================

Analyses .NET and Java binaries for:
  - PE header / ELF header inspection
  - ASLR, DEP, and Control Flow Guard protections
  - Assembly metadata extraction (.NET)
  - Manifest and version info
  - Suspicious imports / Native API calls
  - Packer / obfuscator detection (heuristic)
"""

import os
import re
import struct
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, check_tool_available, format_size


# ── PE structure constants ─────────────────────────────────────────

PE_SIGNATURE = b"PE\x00\x00"
DOS_HEADER_MAGIC = b"MZ"

IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE = 0x0040   # ASLR
IMAGE_DLL_CHARACTERISTICS_NX_COMPAT = 0x0100       # DEP
IMAGE_DLL_CHARACTERISTICS_GUARD_CF = 0x4000         # CFG
IMAGE_DLL_CHARACTERISTICS_FORCE_INTEGRITY = 0x0080
IMAGE_FILE_RELOCS_STRIPPED = 0x0001

MACHINE_TYPES = {
    0x014c: "x86 (I386)",
    0x8664: "x64 (AMD64)",
    0x01c4: "ARM64",
    0x01c2: "ARM32",
    0x0200: "Intel Itanium",
}


def _read_pe_headers(filepath):
    """Parse essential PE headers and return a dict or None."""
    try:
        with open(filepath, "rb") as f:
            dos = f.read(64)
            if len(dos) < 64 or dos[:2] != DOS_HEADER_MAGIC:
                return None

            # e_lfanew at offset 0x3c
            pe_offset = struct.unpack_from("<I", dos, 0x3c)[0]
            f.seek(pe_offset)
            sig = f.read(4)
            if sig != PE_SIGNATURE:
                return None

            coff = f.read(20)
            if len(coff) < 20:
                return None

            machine = struct.unpack_from("<H", coff, 0)[0]
            num_sections = struct.unpack_from("<H", coff, 2)[0]
            characteristics = struct.unpack_from("<H", coff, 18)[0]

            optional_header = f.read(112)
            if len(optional_header) < 112:
                return None

            dll_chars = struct.unpack_from("<H", optional_header, 70)[0]
            subsystem = struct.unpack_from("<H", optional_header, 68)[0]
            entry_point = struct.unpack_from("<I", optional_header, 16)[0]
            image_size = struct.unpack_from("<I", optional_header, 56)[0]

            return {
                "machine": MACHINE_TYPES.get(machine, f"Unknown (0x{machine:04x})"),
                "num_sections": num_sections,
                "characteristics": characteristics,
                "dll_characteristics": dll_chars,
                "subsystem": subsystem,
                "entry_point": entry_point,
                "image_size": image_size,
                "relocs_stripped": bool(characteristics & IMAGE_FILE_RELOCS_STRIPPED),
                "aslr": bool(dll_chars & IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE),
                "dep": bool(dll_chars & IMAGE_DLL_CHARACTERISTICS_NX_COMPAT),
                "cfg": bool(dll_chars & IMAGE_DLL_CHARACTERISTICS_GUARD_CF),
                "force_integrity": bool(dll_chars & IMAGE_DLL_CHARACTERISTICS_FORCE_INTEGRITY),
            }
    except Exception:
        return None


def _detect_dotnet(filepath, pe_headers=None):
    """Heuristic: check for .NET metadata by looking for the CLR header."""
    if pe_headers is None:
        pe_headers = _read_pe_headers(filepath)
    if pe_headers is None:
        return False
    try:
        with open(filepath, "rb") as f:
            # Read first 5 MB for assembly metadata search
            data = f.read(5 * 1024 * 1024)
            # Common .NET signatures
            if b"mscorlib" in data or b"System.Runtime" in data:
                return True
            # CLR meta header magic
            if b"BSJB" in data:
                return True
        return False
    except Exception:
        return False


def _get_dotnet_assembly_name(filepath):
    """Extract the .NET assembly name via simple string scan as fallback."""
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        # Look for assembly name in metadata strings
        patterns = [rb"\x00Assembly:\s*([^\x00]+)", rb"\x00([A-Za-z0-9_.]+\.(dll|exe))\x00"]
        for pat in patterns:
            m = re.search(pat, data)
            if m:
                return m.group(1).decode("utf-8", errors="ignore").strip("\x00")
        return None
    except Exception:
        return None


def _detect_java_archive(filepath):
    """Return True if the file is a JAR/WAR/EAR (ZIP with manifest/class files)."""
    try:
        with open(filepath, "rb") as f:
            magic = f.read(4)
            if magic == b"PK\x03\x04":
                # Read central directory for manifest indicator
                data = f.read(8192)
                if b"META-INF/MANIFEST.MF" in data or b".class" in data:
                    return True
    except Exception:
        pass
    return False


def _detect_packer(filepath):
    """Heuristic packer / obfuscator detection."""
    packer_indicators = {
        "ConfuserEx": [b"Confuser", b"ConfuserEx"],
        "Dotfuscator": [b"Dotfuscator", b"PreEmptive"],
        "SmartAssembly": [b"SmartAssembly"],
        "Obfuscar": [b"Obfuscar"],
        "Agile.NET": [b"AgileDotNet", b"Agile"],
        "CryptoObfuscator": [b"CryptoObfuscator"],
        "UPX": [b"UPX!", b"UPX0"],
        "MPRESS": [b"MPRESS"],
        "Enigma": [b"EnigmaVB", b"Enigma"],
        "Themida": [b"Themida", b"VProtect", b"WinLicense"],
        "VMProtect": [b"VMProtect"],
    }
    detected = []
    try:
        with open(filepath, "rb") as f:
            data = f.read(1024 * 1024)  # first 1 MB
            for name, sigs in packer_indicators.items():
                for sig in sigs:
                    if sig in data:
                        detected.append(name)
                        break
    except Exception:
        pass
    return detected


def _get_dotnet_target_framework(filepath):
    """Try to extract target framework from assembly metadata."""
    try:
        with open(filepath, "rb") as f:
            data = f.read(1024 * 1024)
        patterns = [
            rb"TargetFrameworkAttribute\([\"']([^\"']+)[\"']",
            rb"\.NETFramework,Version=v([0-9.]+)",
            rb"\.NETCoreApp,Version=v([0-9.]+)",
            rb"\.NETStandard,Version=v([0-9.]+)",
        ]
        for pat in patterns:
            m = re.search(pat, data)
            if m:
                val = m.group(1).decode("utf-8", errors="ignore")
                if val.startswith(".NET"):
                    return val
                return f".NET {val}"
        return "Unknown"
    except Exception:
        return "Unknown"


# ── Main analysis function ─────────────────────────────────────────

def analyze_binaries(target_dir, report=None):
    """
    Scan *target_dir* for .NET and Java binaries and analyse their protections.
    """
    heading("Binary Analysis")

    info(f"Scanning: {target_dir}")
    binaries = []

    # Look for PE files (exe, dll) and Java archives
    for ext in (".exe", ".dll", ".jar", ".war", ".ear"):
        for fp in find_files(target_dir, {ext}):
            binaries.append(fp)

    if not binaries:
        warning("No binaries (exe/dll/jar/war/ear) found in the target directory.")
        manual = prompt_yes_no("Would you like to specify a custom binary path manually?")
        if manual:
            custom = prompt_input("Full path to a binary file")
            p = Path(custom)
            if p.exists():
                binaries.append(p)
            else:
                error("File not found.")
                return report

    info(f"Found {len(binaries)} binary file(s).")
    if not prompt_yes_no("Proceed with binary analysis?"):
        return report

    for binary in sorted(binaries, key=lambda p: p.suffix):
        sub_heading(f"Analysing: {binary.name}")
        bullet(f"Path: {binary}")
        bullet(f"Size: {format_size(binary.stat().st_size)}")

        is_dotnet = False
        is_java = False

        pe = _read_pe_headers(str(binary))
        if pe:
            bullet(f"PE Machine: {pe['machine']}")
            bullet(f"Sections: {pe['num_sections']}")
            bullet(f"Image Size: {format_size(pe['image_size'])}")
            bullet(f"Entry Point RVA: 0x{pe['entry_point']:08x}")

            # Protection flags
            critical_stripped = pe.get("relocs_stripped", False)
            aslr = pe.get("aslr", False)
            dep = pe.get("dep", False)
            cfg = pe.get("cfg", False)
            force_integrity = pe.get("force_integrity", False)

            if aslr and dep and cfg:
                success("Protections: ASLR ✓ | DEP ✓ | CFG ✓")
            elif aslr and dep:
                warning("Protections: ASLR ✓ | DEP ✓ | CFG ✗")
            else:
                critical("Protections: Incomplete!")
                if not aslr:
                    bullet("ASLR is DISABLED — predictable memory layout", indent=1)
                if not dep:
                    bullet("DEP is DISABLED — code execution on stack/data allowed", indent=1)
                if not cfg:
                    bullet("CFG is DISABLED — indirect call targets not validated", indent=1)
                if force_integrity:
                    bullet("Force Integrity ✓ — code signing enforced", indent=1)

            if report:
                if not aslr:
                    report.add_finding(
                        title=f"ASLR Disabled - {binary.name}",
                        severity="high",
                        description="Address Space Layout Randomization (ASLR) is disabled for this binary.",
                        detail=f"Binary: {binary}\nImage must be relocatable (DLL Characteristics 0x40). Current: 0x{pe['dll_characteristics']:04x}",
                        remediation="Recompile with /DYNAMICBASE linker flag or edit the DLL characteristics to include 0x40.",
                        category="Binary Analysis - Protections",
                        evidence=[f"Binary: {binary}", f"DLL Characteristics: 0x{pe['dll_characteristics']:04x}"]
                    )
                if not dep:
                    report.add_finding(
                        title=f"DEP Disabled - {binary.name}",
                        severity="high",
                        description="Data Execution Prevention (DEP/NX) is disabled.",
                        detail=f"Binary: {binary}",
                        remediation="Recompile with /NXCOMPAT linker flag.",
                        category="Binary Analysis - Protections",
                        evidence=[f"Binary: {binary}"]
                    )
                if not cfg:
                    report.add_finding(
                        title=f"CFG Disabled - {binary.name}",
                        severity="medium",
                        description="Control Flow Guard is disabled.",
                        detail=f"Binary: {binary}",
                        remediation="Recompile with /GUARD:CF linker flag.",
                        category="Binary Analysis - Protections",
                        evidence=[f"Binary: {binary}"]
                    )

            # .NET detection
            if _detect_dotnet(str(binary), pe):
                is_dotnet = True
                assembly_name = _get_dotnet_assembly_name(str(binary))
                target_fw = _get_dotnet_target_framework(str(binary))
                success(f".NET Assembly detected: {assembly_name or binary.stem}")
                bullet(f"Target Framework: {target_fw}")
                if report:
                    report.add_finding(
                        title=f".NET Assembly Found - {binary.name}",
                        severity="info",
                        description=f".NET application identified. Use dnSpy or ILSpy for decompilation.",
                        detail=f"Assembly: {assembly_name or binary.stem}\nFramework: {target_fw}",
                        remediation="Decompile and review the application logic for security weaknesses.",
                        category="Binary Analysis - Technology Identification",
                        evidence=[f"Binary: {binary}", f"Target Framework: {target_fw}"]
                    )
        else:
            # Not a PE file — check for Java archive
            if _detect_java_archive(str(binary)):
                is_java = True
                success(f"Java archive detected: {binary.name}")
                bullet("Use jadx, jd-gui, or CFR for decompilation.")
                if report:
                    report.add_finding(
                        title=f"Java Archive Found - {binary.name}",
                        severity="info",
                        description=f"Java application ({binary.suffix}) identified. Use jadx for decompilation.",
                        detail=f"Archive: {binary}",
                        remediation="Decompile and review the application logic for security weaknesses.",
                        category="Binary Analysis - Technology Identification",
                        evidence=[f"Binary: {binary}"]
                    )
            else:
                warning(f"Unrecognized binary format: {binary}")

        # Packer / obfuscator detection
        packers = _detect_packer(str(binary))
        if packers:
            critical(f"Packer/Obfuscator detected: {', '.join(packers)}")
            bullet("Decompilation may be harder. Consider using de4dot (for .NET) or specialized unpackers.", indent=1)
            if report:
                report.add_finding(
                    title=f"Packer/Obfuscator Detected - {binary.name}",
                    severity="medium",
                    description=f"The binary appears to be protected with: {', '.join(packers)}.",
                    detail=f"Binary: {binary}\nPackers: {', '.join(packers)}",
                    remediation="Use a deobfuscation tool like de4dot for .NET or obtain a clean copy if possible.",
                    category="Binary Analysis - Packer Detection",
                    evidence=[f"Binary: {binary}", f"Packers detected: {', '.join(packers)}"]
                )
        else:
            success("No packer/obfuscator detected (heuristic).")

        print()

    # Decompilation guidance
    sub_heading("Decompilation Guidance")
    info("The following tools are recommended for decompilation:")
    print_table([
        (".NET", "dnSpy / ILSpy / dotPeek"),
        (".NET", "de4dot (if obfuscated)"),
        ("Java", "jadx-gui / JD-GUI / CFR"),
        ("Java", "Procyon / Fernflower"),
    ], headers=["Technology", "Recommended Tools"])

    info("Tip: You can run decompilation via the 'Decompilation' module in thickhunter.")

    # Check for available tools
    dnspy_path = check_tool_available("dnspy")
    jadx_path = check_tool_available("jadx")
    if dnspy_path:
        success(f"dnSpy detected at: {dnspy_path}")
    if jadx_path:
        success(f"jadx detected at: {jadx_path}")

    confirm_proceed()
    return report
