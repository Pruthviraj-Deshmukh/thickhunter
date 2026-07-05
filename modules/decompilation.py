"""
Decompilation Module
====================

Automates and guides decompilation of thick client binaries:
  - dnSpy / ILSpy for .NET assemblies
  - jadx for Java archives (JAR, WAR, EAR, APK)
  - Java decompiler selection guidance
  - Obfuscation handling
  - Decompiled output analysis
"""

import os
import subprocess
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, run_tool, check_tool_available, format_size


def _get_dnspy_decompile_cmd(dnspy_path, input_file, output_dir):
    """Construct command to decompile a .NET assembly with dnSpy."""
    return [dnspy_path, "-o", output_dir, input_file]


def _get_ilspy_cmd(ilspy_path, input_file, output_dir):
    """Construct command to decompile a .NET assembly with ILSpy."""
    return [ilspy_path, "-o", output_dir, "-p", input_file]


def _get_jadx_cmd(jadx_path, input_file, output_dir):
    """Construct command to decompile a Java archive with jadx."""
    return [jadx_path, "-d", output_dir, input_file]


def decompile_application(target_dir, report=None):
    """
    Interactive decompilation assistance for .NET and Java thick client binaries.

    Returns the report object. The decompiled output directory is stored in
    ``report.metadata["decompiled_dir"]`` so downstream modules (config_analysis,
    deserialization) can scan the decompiled source automatically.
    """
    heading("Decompilation Analysis")

    info("Decompilation is a critical step in thick client pentesting.")
    info("It reveals the application logic, hardcoded secrets, and business logic flaws.")
    info("After decompilation, thickhunter will automatically scan the decompiled source")
    info("for hardcoded secrets, deserialization sinks, and configuration issues.")

    # Step 1: Identify binaries
    sub_heading("Step 1: Identify Target Binaries")

    binaries = []
    for ext in (".exe", ".dll", ".jar", ".war", ".ear", ".apk"):
        for fp in find_files(target_dir, {ext}):
            # Skip resource-only DLLs
            if fp.stat().st_size > 1024:  # > 1KB
                binaries.append(fp)

    if not binaries:
        warning("No suitable binaries found for decompilation.")
        custom = prompt_input("Enter a full path to a binary file (.exe, .dll, .jar, .war)")
        if custom and Path(custom).exists():
            binaries = [Path(custom)]
        else:
            error("No binaries to decompile.")
            confirm_proceed()
            return report

    info(f"Found {len(binaries)} binary file(s) suitable for decompilation:")
    for b in binaries:
        size_str = format_size(b.stat().st_size)
        _type = ".NET" if b.suffix in (".exe", ".dll") else "Java"
        bullet(f"{b} [{_type}, {size_str}]")

    # Step 2: Choose a binary to decompile
    if len(binaries) > 1:
        binary = prompt_choice(
            "Select a binary to decompile (or 'All' for batch)",
            [str(b) for b in binaries] + ["All"],
            default=str(binaries[0])
        )
        if binary == "All":
            binaries_to_decompile = binaries
        else:
            binaries_to_decompile = [Path(binary)]
    else:
        binaries_to_decompile = binaries

    # Step 3: Technology-specific setup
    all_decompiled_dirs = []
    for binary in binaries_to_decompile:
        sub_heading(f"Decompiling: {binary.name}")

        output_dir = None
        if binary.suffix in (".exe", ".dll"):
            output_dir = _handle_dotnet_decompilation(binary, report)
        elif binary.suffix in (".jar", ".war", ".ear", ".apk"):
            output_dir = _handle_java_decompilation(binary, report)
        else:
            warning(f"Unknown binary type: {binary.suffix}")

        if output_dir:
            all_decompiled_dirs.append(output_dir)
        confirm_proceed()

    # Store the first decompiled output dir on report metadata so downstream
    # modules (config_analysis, deserialization) can pick it up automatically.
    if all_decompiled_dirs and report is not None:
        report.metadata["decompiled_dir"] = all_decompiled_dirs[0]
        info(f"Decompiled source at: {all_decompiled_dirs[0]}")
        info("Will automatically scan decompiled source for secrets and vulnerabilities.")

    return report


def _handle_dotnet_decompilation(binary, report):
    """Handle .NET decompilation workflow. Returns the output directory path or None."""
    info("Technology: .NET / C#")

    # Check for available tools
    dnspy = check_tool_available("dnspy")
    ilspy = check_tool_available("ilspy")

    if dnspy:
        success(f"dnSpy found at: {dnspy}")
    if ilspy:
        success(f"ILSpy found at: {ilspy}")

    if not dnspy and not ilspy:
        warning("No .NET decompiler found on PATH.")
        info("Recommended decompilation tools:")
        print_table([
            ("dnSpy", "https://github.com/dnSpy/dnSpy/releases", "Most powerful .NET decompiler with debugging"),
            ("ILSpy", "https://github.com/icsharpcode/ILSpy/releases", "Open-source .NET decompiler"),
            ("dotPeek", "https://www.jetbrains.com/decompiler/", "JetBrains free .NET decompiler"),
            ("JustDecompile", "https://www.telerik.com/products/decompiler.aspx", "Telerik's free decompiler"),
        ], headers=["Tool", "URL", "Description"])

        tool_path = prompt_input("Enter path to dnSpy or ILSpy executable (or press Enter to skip)")
        if tool_path:
            dnspy = tool_path
        else:
            info("Proceeding with manual decompilation guidance.")

    output_dir = prompt_input("Output directory for decompiled source", default=str(binary.parent / f"{binary.stem}_decompiled"))
    decompiled_ok = False

    # Run decompilation if tool is available
    if dnspy:
        info("Running dnSpy decompilation (command-line mode)...")
        result = run_tool(dnspy, ["-o", output_dir, str(binary)], timeout=300)
        if result["returncode"] == 0 or ("saved" in result["stdout"].lower() or "success" in result["stdout"].lower()):
            success(f"Decompilation to: {output_dir}")
            decompiled_ok = Path(output_dir).exists()
        else:
            warning(f"dnSpy CLI may not have completed cleanly: {result['stderr'][:200]}")
            info("Recommendation: Use dnSpy GUI for interactive decompilation and debugging.")
            info("  - Open the assembly in dnSpy")
            info("  - Set breakpoints and modify IL code")
            info("  - Export the decompiled project: File -> Export to Project")

    elif ilspy:
        info("Running ILSpy decompilation...")
        result = run_tool(ilspy, ["-o", output_dir, "-p", str(binary)], timeout=300)
        if result["returncode"] == 0:
            success(f"Decompilation to: {output_dir}")
            decompiled_ok = Path(output_dir).exists()
        else:
            warning(f"ILSpy may not have completed: {result['stderr'][:200]}")
    else:
        info("Manual steps:")
        bullet("1. Download and install dnSpy from GitHub")
        bullet("2. Open the .NET assembly in dnSpy")
        bullet("3. Navigate through namespaces and classes")
        bullet("4. Look for: hardcoded secrets, authentication logic, crypto algorithms")
        bullet("5. Use 'Edit Method' (Ctrl+Shift+E) to modify IL/MSIL code")
        bullet("6. Use 'Export to Project' for complete source extraction")

    # Key things to look for in decompiled .NET code
    sub_heading(f"Key Areas to Review in {binary.name}")
    review_areas = [
        "Authentication logic — look for hardcoded credentials or bypasses",
        "License / activation checks — look for if(licensed) or similar patterns",
        "Encryption / hashing — find encryption keys, algorithms, and IVs",
        "Network endpoints — API URLs, database connection strings",
        "Assembly.Load / reflection — dynamic loading of code",
        "Process.Start — execution of external processes",
        "Registry access — reading/writing registry keys",
        "DllImport / P/Invoke — native API calls",
        "Debug / trace flags — development artifacts left in release builds",
    ]
    for area in review_areas:
        bullet(area)

    if report:
        report.add_finding(
            title=f".NET Decompilation: {binary.name}",
            severity="info",
            description=f".NET binary decompiled/reviewed.",
            detail=f"Binary: {binary}\nOutput: {output_dir}",
            remediation="Review decompiled code for hardcoded secrets, weak crypto, backdoors, and logical flaws.",
            category="Decompilation Analysis",
            evidence=[f"Binary: {binary}", f"Output: {output_dir}"]
        )

    return output_dir if decompiled_ok else None


def _handle_java_decompilation(binary, report):
    """Handle Java decompilation workflow. Returns the output directory path or None."""
    info("Technology: Java")

    # Check for available tools
    jadx = check_tool_available("jadx")

    if jadx:
        success(f"jadx found at: {jadx}")
    else:
        warning("jadx not found on PATH.")
        info("Recommended Java decompilation tools:")
        print_table([
            ("jadx-gui", "https://github.com/skylot/jadx/releases", "Best overall Java decompiler"),
            ("JD-GUI", "https://java-decompiler.github.io/", "Simple, widely used"),
            ("CFR", "https://www.benf.org/other/cfr/", "Excellent for complex code"),
            ("Procyon", "https://github.com/mstrobel/procyon", "Good alternative to CFR"),
            ("Fernflower", "Built into IntelliJ IDEA", "IntellIJ's built-in decompiler"),
        ], headers=["Tool", "URL", "Description"])

        jadx = prompt_input("Enter path to jadx executable (or press Enter to skip)")

    output_dir = prompt_input("Output directory for decompiled source", default=str(binary.parent / f"{binary.stem}_decompiled"))
    decompiled_ok = False

    if jadx and os.path.isfile(jadx):
        info("Running jadx decompilation...")
        result = run_tool(jadx, ["-d", output_dir, str(binary)], timeout=300)
        if result["returncode"] == 0:
            success(f"Decompilation to: {output_dir}")
            decompiled_ok = Path(output_dir).exists()
        else:
            error(f"jadx failed: {result['stderr'][:200]}")
            info("Try using jadx-gui for interactive decompilation.")
    elif jadx and not os.path.isfile(jadx) and binary.suffix == ".apk":
        # APK but jadx not found
        info("APK detected. Use jadx or apktool:")
        bullet("jadx-gui app.apk (for Java source code)")
        bullet("apktool d app.apk (for resources and smali)")
    else:
        info("Manual steps:")
        bullet("1. Download and install jadx-gui from GitHub")
        bullet("2. Open the JAR/WAR/EAR/APK in jadx-gui")
        bullet("3. Browse the decompiled source tree")
        bullet("4. Look for: hardcoded secrets, authentication logic, RMI registries")
        bullet("5. Export the full source: File -> Save as gradle project")

    # Key areas to review
    sub_heading(f"Key Areas to Review in {binary.name}")
    review_areas = [
        "Authentication — look for JWT tokens, hardcoded credentials, session handling",
        "JNDI lookups — potential for JNDI injection (Log4Shell style)",
        "RMI registries — look for Registry.rebind() or Registry.lookup()",
        "Serialization — ObjectInputStream, readObject, Externalizable",
        "Runtime.exec — command execution with user input",
        "Class.forName — dynamic class loading from untrusted sources",
        "X509TrustManager — custom certificate validation",
        "Spring beans — check for actuator endpoints, insecure configurations",
        "JMX — check for exposed MBeans",
        "Database connections — JDBC URLs with credentials",
    ]
    for area in review_areas:
        bullet(area)

    if report:
        report.add_finding(
            title=f"Java Decompilation: {binary.name}",
            severity="info",
            description=f"Java archive decompiled/reviewed.",
            detail=f"Binary: {binary}\nOutput: {output_dir}",
            remediation="Review decompiled code for hardcoded secrets, serialization sinks, JNDI lookups, and authentication flaws.",
            category="Decompilation Analysis",
            evidence=[f"Binary: {binary}", f"Output: {output_dir}"]
        )

    return output_dir if decompiled_ok else None


def deobfuscation_guide(report=None):
    """Provide guidance on deobfuscation if needed."""
    sub_heading("Deobfuscation Guidance")

    info("If the application is obfuscated, standard decompilation may produce confusing results.")
    info("Common obfuscators and deobfuscation tools:")

    print_table([
        (".NET", "ConfuserEx", "de4dot (https://github.com/de4dot/de4dot)"),
        (".NET", "Dotfuscator", "de4dot"),
        (".NET", "SmartAssembly", "de4dot / SmartAssembly Deobfuscator"),
        (".NET", "Agile.NET", "de4dot"),
        (".NET", "CryptoObfuscator", "de4dot"),
        (".NET", "Obfuscar", "de4dot"),
        (".NET", "Babel Obfuscator", "de4dot"),
        ("Java", "ProGuard", "jadx handles this well"),
        ("Java", "ZKM (Zelix KlassMaster)", "Specialized deobfuscator needed"),
        ("Java", "DashO", "Specialized deobfuscator needed"),
        ("Java", "Stringer", "jadx with deobfuscation plugins"),
        ("Java", "Allatori", "jadx handles basic obfuscation"),
    ], headers=["Platform", "Obfuscator", "Deobfuscation Tool"])

    info("de4dot usage:")
    bullet("de4dot -f <assembly> -o <output>")
    bullet("de4dot -r <directory> (recursive, all assemblies)")

    confirm_proceed()
    return report
