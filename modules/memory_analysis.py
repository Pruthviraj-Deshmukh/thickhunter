"""
Memory & Process Analysis Module
=================================

Analyses process memory and crash/minidump files for sensitive data:
  - Process discovery: list running processes matching app name
  - Live process memory reading (Windows: ReadProcessMemory via ctypes,
    Linux: /proc/<pid>/mem)
  - ASCII and Unicode string extraction from binary/dump files
  - Pattern matching against extracted strings for credentials, tokens, keys
  - Minidump (.dmp, .mdmp, .hdmp) file discovery and scanning
  - Process dump guidance (Task Manager, ProcDump)
"""

import os
import re
import struct
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, format_size, is_windows, is_linux


# ── Memory-sensitive patterns ──────────────────────────────────────

MEMORY_SECRET_PATTERNS = [
    (r"(?i)(password|passwd|pwd)\s*[=:]\s*\S{4,60}", "Password-like value"),
    (r"(?i)(secret|token|apikey|api[_-]?key)\s*[=:]\s*\S{8,}", "Secret/Token/API key"),
    (r"(?i)(connection\s*string|conn_str|jdbc:|sqlserver|mongodb[s]?://|redis://)", "Connection string"),
    (r"(?i)(encrypt(ion)?_?key|private[_-]?key|aes[_-]?key|rsa[_-]?key)", "Crypto key reference"),
    (r"(?i)(ssn|social[_-]?security|credit[_-]?card|cc[_-]?num|pan\b)", "PII/Card data"),
    (r"-----BEGIN (RSA |DSA |EC )?PRIVATE KEY-----", "Inline private key"),
    (r"(?i)(jwt[_-]?secret|bearer\s+[A-Za-z0-9_-]{20,})", "JWT token/bearer"),
    (r"(?i)(aws[_-]?(access|secret|key)|s3[_-]?(key|secret))", "AWS credential"),
    (r"(?i)(client[_-]?secret|oauth[_-]?secret)", "OAuth secret"),
    (r"(?i)(authorization|auth_token)\s*[=:]\s*\S{8,}", "Authorization header/token"),
    (r"(?i)(license[_-]?key|activation[_-]?code|product[_-]?key)", "License key"),
    (r"\b[A-Za-z0-9+/]{40,}={0,2}\b", "Base64 data (≥ 40 chars — potential secret)"),
]

# Minimum string length for extraction (filters noise)
MIN_ASCII_STRING_LEN = 6
MIN_UNICODE_STRING_LEN = 6

# Max bytes to read from a memory region / dump file
MAX_MEMORY_READ = 10 * 1024 * 1024  # 10 MB


# ── String extraction ──────────────────────────────────────────────

def _extract_ascii_strings(data, min_len=MIN_ASCII_STRING_LEN):
    """
    Extract printable ASCII strings of at least *min_len* from *data*.

    A "printable ASCII string" is a contiguous sequence of characters
    in the range 0x20–0x7E, terminated by a null byte or non-printable char.
    """
    strings = []
    current = []
    for byte in data:
        if 0x20 <= byte <= 0x7E:
            current.append(chr(byte))
        else:
            if len(current) >= min_len:
                strings.append("".join(current))
            current = []
    if len(current) >= min_len:
        strings.append("".join(current))
    return strings


def _extract_unicode_strings(data, min_len=MIN_UNICODE_STRING_LEN):
    """
    Extract UTF-16LE strings of at least *min_len* characters from *data*.

    Scans for sequences of 2-byte wide characters where the high byte is 0x00
    and the low byte is in the printable ASCII range.
    """
    strings = []
    current = []
    i = 0
    while i < len(data) - 1:
        low = data[i]
        high = data[i + 1]
        if high == 0x00 and 0x20 <= low <= 0x7E:
            current.append(chr(low))
            i += 2
        else:
            if len(current) >= min_len:
                strings.append("".join(current))
            current = []
            i += 1
    if len(current) >= min_len:
        strings.append("".join(current))
    return strings


def _extract_all_strings(data):
    """Extract both ASCII and Unicode strings, deduplicated."""
    ascii_strs = _extract_ascii_strings(data)
    unicode_strs = _extract_unicode_strings(data)
    seen = set()
    all_strs = []
    for s in ascii_strs + unicode_strs:
        if s not in seen:
            seen.add(s)
            all_strs.append(s)
    return all_strs


# ── Pattern scanning ───────────────────────────────────────────────

def _scan_strings_for_secrets(strings):
    """
    Scan a list of extracted strings for sensitive patterns.

    Returns a list of dicts: {pattern_name, match, context}.
    """
    findings = []
    for s in strings:
        for pattern, name in MEMORY_SECRET_PATTERNS:
            m = re.search(pattern, s)
            if m:
                start = max(0, m.start() - 10)
                end = min(len(s), m.end() + 30)
                context = s[start:end]
                findings.append({
                    "pattern": name,
                    "match": m.group()[:120],
                    "context": context.strip(),
                })
                break  # one finding per string to avoid spam
    return findings


# ── Process discovery ──────────────────────────────────────────────

def _list_processes_windows():
    """List processes using tasklist command (cross-platform via subprocess)."""
    import subprocess
    try:
        result = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode != 0:
            return []
        processes = []
        for line in result.stdout.strip().split("\n"):
            parts = line.strip('"').split('","')
            if len(parts) >= 2:
                name = parts[0].strip('"')
                pid_str = parts[1].strip('"')
                if pid_str.isdigit():
                    processes.append((name, int(pid_str)))
        return processes
    except (FileNotFoundError, subprocess.TimeoutExpired, Exception):
        return []


def _list_processes_linux():
    """List processes via /proc filesystem."""
    processes = []
    try:
        for pid_dir in Path("/proc").iterdir():
            if pid_dir.is_dir() and pid_dir.name.isdigit():
                try:
                    pid = int(pid_dir.name)
                    cmdline = (pid_dir / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                    if cmdline:
                        name = cmdline.split()[0] if cmdline else "unknown"
                        name = Path(name).name
                        processes.append((name, pid))
                except (PermissionError, ValueError, OSError):
                    pass
    except PermissionError:
        pass
    return processes


def _discover_processes():
    """Discover processes using platform-appropriate method."""
    if is_windows():
        return _list_processes_windows()
    elif is_linux():
        return _list_processes_linux()
    return []


def analyze_processes(target_dir, report=None):
    """Interactive process discovery and selection."""
    sub_heading("Process Discovery")

    info("Searching for running processes on this system...")
    info("Tip: Ensure the target application is running for live memory analysis.")

    processes = _discover_processes()
    if not processes:
        warning("Could not enumerate processes.")
        info("Try running as Administrator (Windows) or root (Linux) for process access.")
        manual_pid = prompt_input("Enter a process PID manually (or press Enter to skip)", default="")
        if manual_pid and manual_pid.isdigit():
            return int(manual_pid)
        return None

    # Filter processes to show only unique names
    seen_names = set()
    unique_procs = []
    for name, pid in sorted(processes, key=lambda p: p[0].lower()):
        if name.lower() not in seen_names:
            seen_names.add(name.lower())
            unique_procs.append((name, pid))

    # Try to guess the target app name from the directory
    target_name = Path(target_dir).name if target_dir else ""
    matches = [(n, p) for n, p in processes if target_name.lower() in n.lower()] if target_name else []

    if matches:
        info(f"Found {len(matches)} process(es) matching the target directory name '{target_name}':")
        for name, pid in matches[:10]:
            bullet(f"PID {pid}: {name}")
        if len(matches) > 1:
            pname = prompt_input("Enter the process name to target (or blank to skip)", default=matches[0][0])
            for name, pid in matches:
                if name.lower() == pname.lower():
                    success(f"Selected: {name} (PID {pid})")
                    return pid
        elif matches:
            if prompt_yes_no(f"Use PID {matches[0][1]} ({matches[0][0]})?"):
                return matches[0][1]

    # Show all processes
    show_all = prompt_yes_no("Show all running processes?", default=False)
    if show_all:
        # Chunk the display
        for i in range(0, len(unique_procs), 30):
            chunk = unique_procs[i:i+30]
            print_table(
                [(n, str(p)) for n, p in chunk],
                headers=["Process Name", "PID"]
            )
            if i + 30 < len(unique_procs):
                confirm_proceed()

    manual_pid = prompt_input("Enter target process PID (or press Enter to skip)", default="")
    if manual_pid and manual_pid.isdigit():
        return int(manual_pid)

    return None


# ── Live memory reading (Windows) ──────────────────────────────────

def _read_process_memory_windows(pid):
    """
    Read process memory segments via Windows API (ctypes).

    Uses VirtualQueryEx + ReadProcessMemory to enumerate readable
    memory pages and dump their contents.

    Returns bytes or None.
    """
    try:
        import ctypes
        from ctypes import wintypes

        # ── Proper MEMORY_BASIC_INFORMATION structure ──────────────
        # MSDN layout (both x86 and x64):
        #   BaseAddress      PVOID    (4 or 8 bytes)
        #   AllocationBase   PVOID    (4 or 8 bytes)
        #   AllocationProtect DWORD   (4 bytes)
        #   PartitionId      WORD     (2 bytes, Win 10+)  
        #   RegionSize       SIZE_T   (4 or 8 bytes)
        #   State            DWORD    (4 bytes)
        #   Protect          DWORD    (4 bytes)
        #   Type             DWORD    (4 bytes)
        class MEMORY_BASIC_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_void_p),
                ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD),
                ("PartitionId", wintypes.WORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD),
                ("Type", wintypes.DWORD),
            ]

        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        PAGE_READONLY = 0x02
        PAGE_READWRITE = 0x04
        PAGE_WRITECOPY = 0x08
        PAGE_EXECUTE_READ = 0x20
        PAGE_EXECUTE_READWRITE = 0x40
        MEM_COMMIT = 0x1000
        _READABLE_PAGES = (PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
                           PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE)

        kernel32 = ctypes.windll.kernel32

        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                                       False, pid)
        if not handle:
            error(f"OpenProcess failed (PID {pid}). Try running as Administrator.")
            return None

        collected = bytearray()
        address = 0
        mbi_size = ctypes.sizeof(MEMORY_BASIC_INFORMATION)

        try:
            while address < 0x7FFFFFFF:  # user space limit
                mbi = MEMORY_BASIC_INFORMATION()
                returned = kernel32.VirtualQueryEx(
                    handle,
                    ctypes.c_void_p(address),
                    ctypes.byref(mbi),
                    ctypes.c_size_t(mbi_size)
                )
                if returned == 0:
                    break  # no more regions

                # COMMIT + readable (data + executable pages)
                if mbi.State & MEM_COMMIT and mbi.Protect in _READABLE_PAGES:
                    # Read up to 1 MB per region to stay responsive
                    chunk_size = min(mbi.RegionSize, 1024 * 1024, MAX_MEMORY_READ - len(collected))
                    if chunk_size <= 0:
                        break
                    read_buf = ctypes.create_string_buffer(chunk_size)
                    bytes_read = ctypes.c_size_t(0)
                    if kernel32.ReadProcessMemory(
                        handle,
                        ctypes.c_void_p(mbi.BaseAddress),
                        read_buf,
                        ctypes.c_size_t(chunk_size),
                        ctypes.byref(bytes_read)
                    ):
                        collected.extend(read_buf.raw[:bytes_read.value])

                if mbi.RegionSize == 0:
                    address += 0x1000
                else:
                    address += mbi.RegionSize

                if len(collected) >= MAX_MEMORY_READ:
                    break

        finally:
            kernel32.CloseHandle(handle)

        return bytes(collected) if collected else None

    except Exception as e:
        error(f"Windows memory reading error: {e}")
        return None


def _read_process_memory_linux(pid):
    """
    Read process memory via /proc/<pid>/mem (Linux).

    Parses /proc/<pid>/maps for readable regions, then reads them
    from /proc/<pid>/mem.

    Returns bytes or None.
    """
    try:
        mem_path = Path(f"/proc/{pid}/mem")
        maps_path = Path(f"/proc/{pid}/maps")
        if not mem_path.exists() or not maps_path.exists():
            error(f"Cannot access /proc/{pid}/mem or /proc/{pid}/maps. Try as root.")
            return None

        collected = bytearray()
        maps_text = maps_path.read_text()
        for line in maps_text.splitlines():
            if not line:
                continue
            parts = line.split()
            addr_range = parts[0]
            perms = parts[1]
            # Only read readable regions (r--)
            if "r" not in perms:
                continue
            # Parse address range
            start_s, end_s = addr_range.split("-")
            start = int(start_s, 16)
            end = int(end_s, 16)
            region_size = min(end - start, MAX_MEMORY_READ - len(collected))
            if region_size <= 0:
                continue

            try:
                with open(mem_path, "rb") as f:
                    f.seek(start)
                    chunk = f.read(region_size)
                    collected.extend(chunk)
                    if len(collected) >= MAX_MEMORY_READ:
                        break
            except (PermissionError, OSError):
                continue

        return bytes(collected)

    except Exception as e:
        error(f"Linux memory reading error: {e}")
        return None


def read_live_memory(pid, report=None):
    """Read process memory from a live process by PID."""
    sub_heading(f"Live Memory Read — PID {pid}")

    if is_windows():
        warning("Windows: Requires Administrator privileges. Memory reading uses ctypes.VirtualQueryEx + ReadProcessMemory.")
        info("If this fails, use Process Dump (menu option below) to capture a minidump instead.")
        if not prompt_yes_no("Attempt to read process memory?"):
            return report

        info(f"Reading memory of PID {pid} (this may take a moment)...")
        data = _read_process_memory_windows(pid)

    elif is_linux():
        warning("Linux: Requires root or ptrace privileges for /proc/<pid>/mem access.")
        if not prompt_yes_no("Attempt to read process memory?"):
            return report

        info(f"Reading memory of PID {pid} via /proc/{pid}/mem...")
        data = _read_process_memory_linux(pid)

    else:
        error("Live memory reading is not supported on this platform.")
        warning("Use the Minidump Scanning option below instead.")
        return report

    if data is None or len(data) == 0:
        error("Could not read process memory.")
        warning("Try running as Administrator/root, or disable any anti-debugging protections.")
        return report

    size_str = format_size(len(data))
    success(f"Read {size_str} from process memory.")
    _analyze_memory_data(data, "Live Process Memory", f"PID {pid}", report)
    return report


# ── Minidump scanning ──────────────────────────────────────────────

DUMP_EXTENSIONS = {".dmp", ".mdmp", ".hdmp", ".dump", ".core", ".minidump"}


def find_minidumps(target_dir):
    """Find minidump / crash dump files in and around the target directory."""
    dumps = []
    for ext in DUMP_EXTENSIONS:
        for fp in find_files(target_dir, {ext}):
            if fp.stat().st_size > 1024:  # > 1KB
                dumps.append(fp)

    # Also check common crash dump locations
    extra_paths = []
    if is_windows():
        extra_envs = [
            os.environ.get("TEMP"),
            os.environ.get("TMP"),
            os.environ.get("LOCALAPPDATA") + "\\CrashDumps" if os.environ.get("LOCALAPPDATA") else None,
            os.environ.get("PROGRAMDATA") + "\\Microsoft\\Windows\\WER\\ReportQueue" if os.environ.get("PROGRAMDATA") else None,
        ]
    else:
        extra_envs = ["/var/crash", "/var/log", "/tmp"]

    for p in extra_envs:
        if p and Path(p).exists():
            for ext in DUMP_EXTENSIONS:
                for fp in find_files(str(p), {ext}):
                    if fp not in dumps:
                        dumps.append(fp)

    return dumps


def scan_minidumps(target_dir, report=None):
    """Find and scan minidump/crash dump files for sensitive data."""
    sub_heading("Minidump / Crash Dump Scanning")

    info("Minidumps contain a snapshot of process memory at the time of a crash.")
    info("They often contain decrypted data, credentials, and secrets.")

    dumps = find_minidumps(target_dir)
    if not dumps:
        info("No minidump files found automatically.")
        info("Common crash dump locations:")
        if is_windows():
            bullet("%TEMP%\\*.dmp or *.mdmp")
            bullet("%LOCALAPPDATA%\\CrashDumps\\")
            bullet("C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportQueue\\")
        else:
            bullet("/var/crash/")
            bullet("/var/log/ (core dumps)")
            bullet("/tmp/")

        manual_path = prompt_input("Enter a dump file path manually (or press Enter to skip)", default="")
        if manual_path:
            p = Path(manual_path)
            if p.exists():
                dumps = [p]
            else:
                error("File not found.")

    if not dumps:
        info("Skipping minidump analysis.")
        if report:
            report.add_finding(
                title="Minidump Analysis",
                severity="info",
                description="No minidump files were available for analysis.",
                detail="Minidumps are typically created when an app crashes. Consider running the app and generating a crash.",
                remediation="Collect minidump files from crash events. On Windows, use Task Manager to create live dumps.",
                category="Memory Analysis - Minidumps",
            )
        return report

    warning(f"Found {len(dumps)} dump file(s).")
    for fp in dumps:
        size = format_size(fp.stat().st_size)
        bullet(f"{fp} ({size})")

    if not prompt_yes_no("Scan these dump files for sensitive data?"):
        return report

    for fp in dumps:
        sub_heading(f"Scanning: {fp.name}")
        bullet(f"Path: {fp}")
        bullet(f"Size: {format_size(fp.stat().st_size)}")

        try:
            # Read up to MAX_MEMORY_READ bytes
            with open(fp, "rb") as f:
                data_size = min(fp.stat().st_size, MAX_MEMORY_READ)
                data = f.read(data_size)

            if len(data) == 0:
                warning("Empty dump file or could not read.")
                continue

            _analyze_memory_data(data, "Minidump", str(fp), report)

        except PermissionError:
            error(f"Permission denied: {fp}")
        except Exception as e:
            error(f"Error reading {fp}: {e}")

        confirm_proceed()

    return report


# ── Shared analysis function ───────────────────────────────────────

def _analyze_memory_data(data, source_type, source_name, report):
    """Extract strings from *data* and scan for sensitive patterns."""
    strings = _extract_all_strings(data)
    info(f"Extracted {len(strings)} unique strings from {source_type}.")

    # Show some stats
    long_strings = [s for s in strings if len(s) > 20]
    if long_strings:
        info(f"Found {len(long_strings)} strings longer than 20 characters.")

    # Scan for secrets
    findings = _scan_strings_for_secrets(strings)

    if findings:
        # Deduplicate by pattern type
        seen_patterns = set()
        unique_findings = []
        for f in findings:
            key = (f["pattern"], f["match"][:50])
            if key not in seen_patterns:
                seen_patterns.add(key)
                unique_findings.append(f)

        critical(f"Found {len(unique_findings)} potential secret(s) in {source_type}!")
        for f_item in unique_findings:
            sev = "critical"
            if any(k in f_item["pattern"].lower() for k in ["pii", "card", "ssn"]):
                sev = "critical"
            elif any(k in f_item["pattern"].lower() for k in ["key", "token", "secret", "password"]):
                sev = "critical"
            elif "connection" in f_item["pattern"].lower():
                sev = "high"
            else:
                sev = "medium"

            sev_color = critical if sev == "critical" else (warning if sev == "high" else info)
            sev_color(f"  [{sev.upper()}] {f_item['pattern']}")
            bullet(f"Match: {f_item['match']}", indent=1)
            if f_item['context']:
                bullet(f"Context: ...{f_item['context']}...", indent=1)

            if report:
                report.add_finding(
                    title=f"Memory/Process: {f_item['pattern']}",
                    severity=sev,
                    description=f"Sensitive data pattern found in {source_type} ({source_name}).",
                    detail=f"Pattern: {f_item['pattern']}\n"
                           f"Source: {source_type} ({source_name})\n"
                           f"Match: {f_item['match']}\n"
                           f"Context: {f_item['context']}",
                    remediation=(
                        "Credentials and secrets should NEVER reside in process memory in plaintext.\n"
                        "Recommendations:\n"
                        "  - Use SecureString (C#) / char[] (Java) instead of string\n"
                        "  - Zero out memory after use\n"
                        "  - Use Windows DPAPI or Credential Manager for credential storage\n"
                        "  - Consider using a Hardware Security Module (HSM) or vault solution"
                    ),
                    category="Memory Analysis - Secrets in Memory",
                    evidence=[
                        f"Source: {source_name} ({source_type})",
                        f"Pattern: {f_item['pattern']}",
                        f"Match: {f_item['match']}",
                    ]
                )
    else:
        success("No obvious secrets found in extracted strings.")
        info("Note: Memory may be encrypted, obfuscated, or the sensitive data may not be in readable ranges.")

    # Show sample strings
    show_strs = prompt_yes_no("Show sample extracted strings?", default=False)
    if show_strs:
        sample = [s for s in strings if len(s) >= 8][:30]
        if sample:
            info(f"Sample strings (first {len(sample)} of {len(strings)}):")
            for s in sample:
                bullet(s[:150])
        else:
            info("No medium-length strings extracted.")

    info(f"Total extracted: {len(strings)} unique strings from {len(data)} bytes of {source_type}.")


# ── Process dump guidance ──────────────────────────────────────────

def process_dump_guidance(report=None):
    """Guide the user in creating a process minidump."""
    sub_heading("Process Dump Guidance")

    info("Creating a minidump of a running process captures its memory for offline analysis.")

    if is_windows():
        info("Method 1: Task Manager (Windows 10/11)")
        bullet("1. Open Task Manager (Ctrl+Shift+Esc)")
        bullet("2. Go to Details tab")
        bullet("3. Right-click the process → Create dump file")
        bullet("4. File is saved to: %TEMP%\\<process>.dmp")

        info("Method 2: ProcDump (Sysinternals)")
        bullet("Download: https://docs.microsoft.com/en-us/sysinternals/downloads/procdump")
        bullet("Usage: procdump.exe -ma <PID> output.dmp")
        bullet("  -ma : Full dump (includes all process memory)")

        info("Method 3: PowerShell")
        bullet('Check for PS: Get-Process -Name <app> | Format-Table Id,ProcessName')
        bullet("Note: PowerShell minidump creation requires external modules.")

    elif is_linux():
        info("Method 1: gcore (GDB)")
        bullet("sudo gcore <PID>")
        bullet("Creates: core.<PID> in the current directory")

        info("Method 2: gdb (manual)")
        bullet("gdb -p <PID>")
        bullet("(gdb) gcore dump.dmp")
        bullet("(gdb) quit")

        info("Method 3: /proc/<pid>/mem (requires root)")
        bullet("Copy /proc/<pid>/mem for raw memory access")
        bullet("Use /proc/<pid>/maps to understand memory layout")

    else:
        info("Process dump on macOS:")
        bullet("sudo lldb -p <PID>")
        bullet("(lldb) process save-core dump.dmp")

    warning("Important:")
    bullet("Full dumps may be VERY large (same as process RAM usage)")
    bullet("Mini dumps are smaller but may not contain all data")
    bullet("Handle dump files carefully — they contain ALL process data including credentials")

    if report:
        report.add_finding(
            title="Process Memory Dump Guidance",
            severity="info",
            description="Process dump creation guidance provided. Dump files can contain plaintext secrets.",
            detail="Techniques: Task Manager (Windows), ProcDump, gcore (Linux), lldb (macOS)",
            remediation="After analysis, securely delete dump files. They contain full process memory including all secrets.",
            category="Memory Analysis - Dump Guidance",
            evidence=[],
        )

    confirm_proceed()
    return report


# ── Main entry point ───────────────────────────────────────────────

def analyze_memory(target_dir, report=None):
    """
    Run all memory analysis steps:
      1. Process discovery
      2. Live memory reading (if process found and user agrees)
      3. Minidump file scanning
      4. Process dump guidance
    """
    heading("Memory & Process Analysis")

    info("Memory analysis reveals secrets that applications keep in RAM at runtime.")
    info("This includes decrypted data, session tokens, credentials, and encryption keys.")
    info("Even 'secure' applications often have secrets in memory.")

    confirm_proceed()

    # Step 1: Process discovery
    pid = analyze_processes(target_dir, report)

    # Step 2: Live memory read
    if pid is not None:
        report = read_live_memory(pid, report)

    # Step 3: Minidump scanning
    report = scan_minidumps(target_dir, report)

    # Step 4: Dump guidance
    report = process_dump_guidance(report)

    return report
