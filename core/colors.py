"""
Terminal color and formatting utilities for thickhunter.

Provides consistent colored output across all modules so the
CLI feels polished and scannable.
"""

import sys
from datetime import datetime


# ── ANSI color codes ──────────────────────────────────────────────

class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    ITALIC = "\033[3m"
    UNDERLINE = "\033[4m"
    BLINK = "\033[5m"

    # Foreground
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    GRAY = "\033[90m"

    # Background
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"
    BG_MAGENTA = "\033[45m"
    BG_CYAN = "\033[46m"
    BG_GRAY = "\033[100m"

    # Light / bright
    LIGHT_RED = "\033[91m"
    LIGHT_GREEN = "\033[92m"
    LIGHT_YELLOW = "\033[93m"
    LIGHT_BLUE = "\033[94m"
    LIGHT_MAGENTA = "\033[95m"
    LIGHT_CYAN = "\033[96m"


# ── Convenience helpers ────────────────────────────────────────────

def _supports_color():
    """Return True if the terminal supports ANSI color."""
    if not sys.stdout.isatty():
        return False
    if sys.platform == "win32":
        # Windows 10+ build 14393+ supports ANSI via VirtualTerminalLevel
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            return kernel32.GetConsoleMode(kernel32.GetStdHandle(-11)) & 0x04 != 0
        except Exception:
            return False
    return True


USE_COLOR = _supports_color()


def colorize(text, color_code):
    """Wrap *text* in *color_code* if the terminal supports color."""
    if USE_COLOR and color_code:
        return f"{color_code}{text}{Colors.RESET}"
    return text


# ── Public helpers (every caller uses these) ──────────────────────

def info(msg):
    print(colorize(f"[*] {msg}", Colors.BLUE))


def success(msg):
    print(colorize(f"[+] {msg}", Colors.GREEN))


def warning(msg):
    print(colorize(f"[!] {msg}", Colors.YELLOW))


def error(msg):
    print(colorize(f"[-] {msg}", Colors.RED))


def critical(msg):
    print(colorize(f"[CRITICAL] {msg}", f"{Colors.BG_RED}{Colors.WHITE}{Colors.BOLD}"))


def heading(title):
    """Print a prominent section header."""
    line = "=" * 70
    print()
    print(colorize(line, Colors.CYAN))
    print(colorize(f"  {title.upper()}", f"{Colors.CYAN}{Colors.BOLD}"))
    print(colorize(line, Colors.CYAN))
    print()


def sub_heading(title):
    """Print a sub-section header."""
    print()
    print(colorize(f"--- {title} ---", f"{Colors.MAGENTA}{Colors.BOLD}"))


def bullet(text, indent=0):
    prefix = "  " * indent + "  • "
    print(colorize(f"{prefix}{text}", Colors.WHITE))


def prompt_input(message, default=None):
    """Ask the user for input with optional default."""
    if default:
        msg = f"{colorize('[?]', Colors.YELLOW)} {message} [{colorize(default, Colors.GRAY)}]: "
    else:
        msg = f"{colorize('[?]', Colors.YELLOW)} {message}: "
    try:
        val = input(msg).strip()
        if not val and default:
            return default
        return val
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)


def prompt_yes_no(message, default=True):
    """Ask a yes/no question."""
    suffix = " [Y/n]: " if default else " [y/N]: "
    msg = f"{colorize('[?]', Colors.YELLOW)} {message}{suffix}"
    try:
        val = input(msg).strip().lower()
        if not val:
            return default
        return val in ("y", "yes")
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)


def prompt_choice(message, options, default=None):
    """Present a numbered list of options and let the user pick one."""
    print()
    print(colorize(f"[?] {message}", Colors.YELLOW))
    for i, opt in enumerate(options, 1):
        indicator = colorize(f" > {i}.", Colors.CYAN)
        print(f"  {indicator} {opt}")
    if default:
        hint = f" [{default}]"
    else:
        hint = ""
    try:
        val = input(f"{colorize('  Choice', Colors.YELLOW)}{hint}: ").strip()
        if not val and default:
            return default
        idx = int(val) - 1
        if 0 <= idx < len(options):
            return options[idx]
        print(colorize("  Invalid choice.", Colors.RED))
        return prompt_choice(message, options, default)
    except (ValueError, IndexError):
        print(colorize("  Invalid choice.", Colors.RED))
        return prompt_choice(message, options, default)
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)


def confirm_proceed():
    """Pause and ask the user to press Enter to continue."""
    try:
        input(colorize(f"\n[..] Press Enter to continue...", Colors.GRAY))
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)


def print_table(rows, headers=None):
    """Print a simple aligned table."""
    if not rows:
        return
    if headers:
        rows = [headers] + rows
    col_widths = []
    for col_idx in range(len(rows[0])):
        col_widths.append(max(len(str(r[col_idx])) for r in rows) + 2)
    for r_idx, row in enumerate(rows):
        line = ""
        for c_idx, cell in enumerate(row):
            line += str(cell).ljust(col_widths[c_idx])
        if headers and r_idx == 0:
            print(colorize(line, f"{Colors.BOLD}{Colors.UNDERLINE}"))
        else:
            print(line)
