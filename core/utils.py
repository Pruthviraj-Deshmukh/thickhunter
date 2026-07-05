"""
Shared utility functions for thickhunter modules.

Includes helpers for:
  - File and path discovery
  - Pattern matching across multiple file types
  - Running external tools (dnSpy, jadx, etc.)
  - Platform detection
"""

import os
import re
import subprocess
import json
from pathlib import Path
from datetime import datetime
from .colors import info, error, success, warning, prompt_input, prompt_yes_no


# ── Platform detection ─────────────────────────────────────────────

def is_windows():
    return os.name == "nt" or sys.platform == "win32"


def is_linux():
    return sys.platform.startswith("linux")


def is_macos():
    return sys.platform == "darwin"


import sys


# ── File discovery ─────────────────────────────────────────────────

def find_files(root_dir, extensions=None, recursive=True):
    """
    Walk *root_dir* and yield files matching one of *extensions*.

    *extensions* should be a set like {".exe", ".dll", ".config"}.
    If None, all files are yielded.
    """
    extensions = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in (extensions or [])}
    root = Path(root_dir)
    if not root.exists():
        return
    if recursive:
        iterator = root.rglob("*")
    else:
        iterator = root.glob("*")
    for fp in sorted(iterator):
        if fp.is_file():
            if not extensions or fp.suffix.lower() in extensions:
                yield fp


def search_in_file(filepath, pattern, flags=0):
    """
    Search *filepath* for lines matching *pattern*.

    Returns a list of dicts: {line_number, line, match}.
    """
    results = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as fh:
            for lineno, line in enumerate(fh, 1):
                m = re.search(pattern, line, flags)
                if m:
                    results.append({
                        "line_number": lineno,
                        "line": line.rstrip(),
                        "match": m.group(),
                    })
    except PermissionError:
        pass
    return results


def scan_directory_for_patterns(root_dir, patterns, file_extensions=None):
    """
    Scan *root_dir* for all *patterns* (compiled regex objects).
    Returns a list of findings grouped by file.
    """
    findings = []
    for fp in find_files(root_dir, file_extensions):
        file_findings = []
        for pat in patterns:
            matches = search_in_file(fp, pat)
            file_findings.extend(matches)
        if file_findings:
            findings.append({
                "file": str(fp),
                "matches": file_findings,
            })
    return findings


# ── External tool execution ────────────────────────────────────────

def run_tool(tool_path, args, timeout=120):
    """
    Run an external tool (dnSpy, jadx, etc.) and return stdout/stderr.

    Returns {"returncode": int, "stdout": str, "stderr": str}.
    """
    if not os.path.isfile(tool_path):
        return {"returncode": -1, "stdout": "", "stderr": f"Tool not found: {tool_path}"}
    try:
        result = subprocess.run(
            [tool_path] + args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
    except FileNotFoundError:
        return {"returncode": -1, "stdout": "", "stderr": f"Tool not found: {tool_path}"}
    except subprocess.TimeoutExpired:
        return {"returncode": -1, "stdout": "", "stderr": "Tool execution timed out."}


def prompt_for_tool_path(tool_name, hint=""):
    """Ask the user for the path to an external tool."""
    msg = f"Enter path to {tool_name}"
    if hint:
        msg += f" ({hint})"
    return prompt_input(msg)


def check_tool_available(tool_name, check_args=None):
    """
    Check if *tool_name* is on the PATH.
    Returns the full path if found, else None.
    """
    check_args = check_args or ["--help"]
    try:
        result = subprocess.run(
            [tool_name] + check_args,
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode in (0, 1):
            return tool_name
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    # Try common install locations
    common_paths = {
        "dnspy": [
            r"C:\Program Files\dnSpy\dnSpy.exe",
            r"C:\Tools\dnSpy\dnSpy.exe",
            "/usr/local/bin/dnspy",
            "/opt/dnSpy/dnSpy.exe",
        ],
        "jadx": [
            "/usr/local/bin/jadx",
            "/opt/jadx/bin/jadx",
            "jadx.bat",
        ],
        "ilspy": [
            r"C:\Program Files\ILSpy\ILSpy.exe",
            "/usr/local/bin/ilspy",
        ],
    }
    if tool_name.lower() in common_paths:
        for p in common_paths[tool_name.lower()]:
            if os.path.isfile(p):
                return p
    return None


# ── Report helpers ─────────────────────────────────────────────────

def generate_timestamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def format_size(bytes_val):
    """Human-readable file size."""
    for unit in ("B", "KB", "MB", "GB"):
        if bytes_val < 1024:
            return f"{bytes_val:.1f} {unit}"
        bytes_val /= 1024
    return f"{bytes_val:.1f} TB"


def load_json_data(rel_path):
    """Load a JSON file from the thickhunter/data/ directory."""
    base = Path(__file__).resolve().parent.parent
    full = base / rel_path
    if not full.exists():
        return {}
    with open(full, "r", encoding="utf-8") as fh:
        return json.load(fh)


# ── OWASP / industry references ────────────────────────────────────

OWASP_DESKTOP_TOP_10 = {
    "DAS-01": "Insecure Data Storage",
    "DAS-02": "Insecure Communication",
    "DAS-03": "Insecure Defaults",
    "DAS-04": "Insufficient Access Control",
    "DAS-05": "Insecure Deserialization",
    "DAS-06": "Insufficient Input Validation",
    "DAS-07": "Insufficient Cryptography",
    "DAS-08": "Code Quality Weaknesses",
    "DAS-09": "Configuration Weaknesses",
    "DAS-10": "Insufficient Logging & Monitoring",
}
