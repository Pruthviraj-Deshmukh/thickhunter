"""
Insecure Deserialization Analysis Module
=========================================

Detects insecure deserialization patterns in .NET and Java thick clients:
  - BinaryFormatter, SoapFormatter, NetDataContractSerializer (.NET)
  - ObjectInputStream, readObject, readUnshared (Java)
  - ysoserial / ysoserial.net payload generation guidance
  - Gadget chain identification
"""

import re
import os
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, search_in_file, check_tool_available
from ..core.utils import load_json_data


# ── .NET deserialization sinks ─────────────────────────────────────

DOTNET_DESERIALIZATION_SINKS = [
    (r"BinaryFormatter\.Deserialize", "BinaryFormatter.Deserialize", "critical"),
    (r"SoapFormatter\.Deserialize", "SoapFormatter.Deserialize", "critical"),
    (r"NetDataContractSerializer\.(ReadObject|Deserialize)", "NetDataContractSerializer", "critical"),
    (r"LosFormatter\.Deserialize", "LosFormatter.Deserialize", "high"),
    (r"ObjectStateFormatter\.Deserialize", "ObjectStateFormatter.Deserialize", "high"),
    (r"JavaScriptSerializer\.Deserialize", "JavaScriptSerializer.Deserialize", "medium"),
    (r"XmlSerializer\.Deserialize", "XmlSerializer.Deserialize", "low"),
    (r"DataContractSerializer\.(ReadObject|Deserialize)", "DataContractSerializer", "low"),
    (r"new\s+BinaryFormatter\s*\(", "new BinaryFormatter()", "critical"),
    (r"TypeNameHandling\s*=\s*(Auto|All|Array|Object|Objects)", "TypeNameHandling=", "critical"),
    (r"SerializationBinder", "Custom SerializationBinder", "info"),
    (r"ISerializable", "ISerializable interface", "info"),
    (r"\[Serializable\]", "Serializable attribute", "info"),
    (r"DeserializeObject\s*<", "DeserializeObject<T> (potential type confusion)", "medium"),
]

# JSON.NET specific
JSONNET_SINKS = [
    (r"TypeNameHandling\.(All|Auto|Array|Object)", "TypeNameHandling.All/Auto/Array/Object", "critical"),
    (r"JsonSerializerSettings\s*\{[^}]*TypeNameHandling", "TypeNameHandling in settings", "critical"),
]

# ── Java deserialization sinks ────────────────────────────────────

JAVA_DESERIALIZATION_SINKS = [
    (r"ObjectInputStream\.(readObject|readUnshared)", "ObjectInputStream.readObject/readUnshared", "critical"),
    (r"new\s+ObjectInputStream", "new ObjectInputStream()", "critical"),
    (r"readResolve", "readResolve method", "medium"),
    (r"writeReplace", "writeReplace method", "medium"),
    (r"Serializable", "implements Serializable", "info"),
    (r"Externalizable", "implements Externalizable", "info"),
    (r"XMLDecoder\.(readObject|parse)", "XMLDecoder.readObject/parse", "critical"),
    (r"SnakeYAML::load", "SnakeYAML.load (deserialization)", "critical"),
    (r"Yaml\.load\s*\(", "Yaml.load (SnakeYAML)", "critical"),
    (r"ObjectMapper\.enableDefaultTyping", "Jackson enableDefaultTyping", "critical"),
    (r"@JsonTypeInfo\(.*use\s*=\s*JsonTypeInfo\.Id\.CLASS", "Jackson polymorphic type", "medium"),
    (r"Fastjson\s*(parse|parseObject)", "Fastjson deserialization", "critical"),
    (r"readExternal", "readExternal method", "medium"),
    (r"readObject\(ObjectInputStream", "Custom readObject", "info"),
]

# ── Deserialization gadget chains ──────────────────────────────────

DOTNET_GADGETS = [
    ("TextFormattingRunProperties", "Works on .NET Framework 4.x", "high"),
    ("ClaimsIdentity", "Works on .NET Framework 4.x", "medium"),
    ("WindowsIdentity", "Works on .NET Framework 4.x", "medium"),
    ("DataSet", "Works on .NET Framework", "high"),
    ("TypeConfuseDelegate", "Uses delegate confusion", "high"),
    ("SessionViewStateHistoryItem", "Useful for ASP.NET ViewState", "medium"),
    ("ObjectDataProvider", "WPF-based gadget", "high"),
    ("PSObject", "PowerShell-based gadget", "high"),
]

JAVA_GADGETS = [
    ("CommonsCollections1-7", "Apache CommonsCollections variants", "critical"),
    ("CommonsBeanUtils", "Apache Commons BeanUtils", "critical"),
    ("Jdk7u21", "JDK 7u21 and earlier", "critical"),
    ("JRE8u20", "JDK 8u20 and earlier", "critical"),
    ("URLDNS", "DNS exfiltration (detection)", "low"),
    ("Spring", "Spring framework gadgets", "high"),
    ("C3P0", "C3P0 connection pool", "high"),
    ("Fastjson", "Fastjson auto-type", "critical"),
    ("Log4j (JNDI)", "Log4Shell JNDI lookups", "critical"),
]


def _scan_file_for_deserialization(filepath, report):
    """Scan a single file for deserialization patterns."""
    findings = []
    content = ""
    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings

    # .NET patterns
    for pattern, name, severity in DOTNET_DESERIALIZATION_SINKS + JSONNET_SINKS:
        for m in re.finditer(pattern, content):
            findings.append({
                "file": str(filepath),
                "sink": name,
                "severity": severity,
                "match": m.group(),
                "line": content[max(0, m.start()-50):m.end()+50].replace("\n", " "),
                "type": ".NET deserialization" if "Binary" in name or "Formatter" in name else "JSON.NET deserialization",
            })

    # Java patterns
    for pattern, name, severity in JAVA_DESERIALIZATION_SINKS:
        for m in re.finditer(pattern, content):
            findings.append({
                "file": str(filepath),
                "sink": name,
                "severity": severity,
                "match": m.group(),
                "line": content[max(0, m.start()-50):m.end()+50].replace("\n", " "),
                "type": "Java deserialization",
            })

    return findings


def analyze_deserialization(target_dir, report=None):
    """
    Search for insecure deserialization patterns in the target application.

    If ``report.metadata["decompiled_dir"]`` is set (by the decompilation
    module), that directory is also scanned automatically for sink patterns.
    """
    heading("Insecure Deserialization Analysis")

    info("Insecure deserialization is one of the most critical vulnerabilities in thick clients.")
    info("Scanning for known deserialization sinks in .NET and Java code...")

    # Determine which source file types to scan
    source_exts = prompt_choice(
        "What type of application are you analyzing?",
        [
            ".NET / C# (will scan .cs, .config, .xml files)",
            "Java (will scan .java, .xml, .properties files)",
            "Both",
            "All text files (broad, may have noise)",
        ],
        default="Both"
    )

    ext_map = {
        ".NET / C# (will scan .cs, .config, .xml files)": {".cs", ".config", ".xml", ".csproj", ".sln"},
        "Java (will scan .java, .xml, .properties files)": {".java", ".xml", ".properties", ".gradle", ".jar"},
        "Both": {".cs", ".java", ".config", ".xml", ".properties", ".csproj"},
        "All text files (broad, may have noise)": None,
    }
    exts = ext_map[source_exts]

    # First, check if target is a decompiled source directory or the raw binary directory
    info(f"Scanning: {target_dir}")
    all_findings = []

    # ── Scan the primary target directory ──────────────────────────
    for fp in find_files(target_dir, exts):
        findings = _scan_file_for_deserialization(fp, report)
        all_findings.extend(findings)

    # ── Auto-include decompiled source if available ────────────────
    decompiled_dir = None
    if report and report.metadata.get("decompiled_dir"):
        dd = report.metadata["decompiled_dir"]
        if Path(dd).exists():
            decompiled_dir = dd
            success(f"Found decompiled source at: {dd}")
            info("Scanning decompiled source for deserialization sinks...")
            for fp in find_files(dd, exts):
                findings = _scan_file_for_deserialization(fp, report)
                all_findings.extend(findings)

    if not all_findings:
        info("No deserialization sinks detected in source files.")
        info("This could mean:")
        bullet("The app is obfuscated — decompile it first, then scan the decompiled source")
        bullet("The app uses higher-level wrappers (e.g., WCF, gRPC) — check the transport layer")
        bullet("The app doesn't use serialization internally")

        # Guidance for deeper analysis — only ask if we didn't already scan decompiled
        if not decompiled_dir:
            has_binary = prompt_yes_no("Do you have decompiled source code available?", default=False)
            if has_binary:
                decompiled_dir_input = prompt_input("Enter the decompiled source directory path")
                for fp in find_files(decompiled_dir_input, exts):
                    findings = _scan_file_for_deserialization(fp, report)
                    all_findings.extend(findings)

        if not all_findings:
            info("No deserialization issues found at the code level.")
            info("Consider testing at runtime:")
            bullet("Intercept network traffic — the app may deserialize data on the wire")
            bullet("Use ysoserial.net or ysoserial to test deserialization endpoints")
            bullet("Check for binary protocols that may use serialization")
            confirm_proceed()
            return report

    # Report findings
    sub_heading(f"Found {len(all_findings)} Deserialization Sink(s)")

    # Group by severity
    critical_findings = [f for f in all_findings if f["severity"] == "critical"]
    high_findings = [f for f in all_findings if f["severity"] == "high"]
    medium_findings = [f for f in all_findings if f["severity"] == "medium"]

    if critical_findings:
        critical(f"CRITICAL: {len(critical_findings)} critical deserialization sink(s) found!")
    if high_findings:
        warning(f"HIGH: {len(high_findings)} high severity sink(s) found.")
    if medium_findings:
        info(f"MEDIUM: {len(medium_findings)} medium severity sink(s) found.")

    for f_idx, finding in enumerate(all_findings, 1):
        sev_label = finding["severity"].upper()
        sev_color = critical if finding["severity"] == "critical" else (warning if finding["severity"] == "high" else info)
        sev_color(f"  [{sev_label}] {finding['sink']}")
        bullet(f"  File: {finding['file']}", indent=1)
        bullet(f"  Match: {finding['match']}", indent=1)
        if finding.get("line"):
            bullet(f"  Context: ...{finding['line'][:120]}...", indent=1)

        if report:
            report.add_finding(
                title=f"Insecure Deserialization: {finding['sink']}",
                severity=finding["severity"],
                description=f"Found deserialization sink in {os.path.basename(finding['file'])}.",
                detail=f"Sink: {finding['sink']}\nFile: {finding['file']}\nMatch: {finding['match'][:100]}",
                remediation=_get_remediation(finding["sink"]),
                category="Deserialization Analysis",
                evidence=[
                    f"File: {finding['file']}",
                    f"Match: {finding['match'][:200]}",
                    f"Sink: {finding['sink']}"
                ]
            )

    # Gadget chain information
    sub_heading("Relevant Gadget Chains")
    tech_choice = prompt_choice(
        "Select technology for gadget chain information:",
        [".NET", "Java", "Both"]
    )

    if tech_choice in (".NET", "Both"):
        info("Known .NET deserialization gadget chains:")
        print_table([
            (name, desc, sev) for name, desc, sev in DOTNET_GADGETS
        ], headers=["Gadget", "Description", "Severity"])

    if tech_choice in ("Java", "Both"):
        info("Known Java deserialization gadget chains:")
        print_table([
            (name, desc, sev) for name, desc, sev in JAVA_GADGETS
        ], headers=["Gadget", "Description", "Severity"])

    # ysoserial guidance
    sub_heading("ysoserial / ysoserial.net Usage")
    info("To exploit identified sinks:")
    print_table([
        (".NET", "ysoserial.net", "https://github.com/pwntester/ysoserial.net"),
        ("Java", "ysoserial", "https://github.com/frohoff/ysoserial"),
    ], headers=["Platform", "Tool", "URL"])

    info("Example usage:")
    bullet('ysoserial.net -f BinaryFormatter -g TextFormattingRunProperties -o base64 -c "calc.exe"')
    bullet('java -jar ysoserial.jar CommonsCollections1 "cmd.exe /c calc.exe" | base64 -w0')

    # Check if tools are available
    if check_tool_available("ysoserial.exe"):
        success("ysoserial.net detected on PATH!")
    if check_tool_available("java", ["-jar", "ysoserial.jar"]):
        # This is a rough check
        pass

    confirm_proceed()
    return report


def _get_remediation(sink_name):
    """Return contextual remediation advice based on the sink name."""
    sink_lower = sink_name.lower()
    if "binaryformatter" in sink_lower:
        return (
            "Replace BinaryFormatter with a safer serializer:\n"
            "  - System.Text.Json.JsonSerializer (for JSON)\n"
            "  - Protobuf-net (for binary, but safe)\n"
            "  - XmlSerializer with a known type list\n"
            "  - DataContractSerializer with KnownTypes\n\n"
            "If BinaryFormatter is unavoidable:\n"
            "  - Use a custom SerializationBinder to restrict types\n"
            "  - Use BinaryFormatter security settings in .NET 5+\n"
            "  - Apply a deserialization allow-list"
        )
    elif "soapformatter" in sink_lower:
        return "SoapFormatter is deprecated and insecure. Migrate to a safe serializer."
    elif "objectinputstream" in sink_lower or "objectinputstream" in sink_lower:
        return (
            "Apply a deserialization filter (JEP 290):\n"
            "  - ObjectInputFilter.Config.setSerialFilter()\n"
            "  - Set reject list for dangerous classes\n"
            "  - Use a allow-list of expected types only\n\n"
            "Consider using safe alternatives:\n"
            "  - Jackson with deserialization configured\n"
            "  - Protocol Buffers\n"
            "  - JSON or XML with safe parsers"
        )
    elif "typenamehandling" in sink_lower:
        return (
            "Do not use TypeNameHandling.All, Auto, Array, or Objects.\n"
            "If you must use JSON.NET with type handling:\n"
            "  - Implement a custom SerializationBinder to restrict types\n"
            "  - Use TypeNameHandling.None (default)\n"
            "  - Consider using a separate type resolution path"
        )
    elif "xmldecoder" in sink_lower:
        return "XMLDecoder is inherently insecure. Avoid it entirely. Use JAXB or a safe XML parser."
    elif "snakeyaml" in sink_lower:
        return "Do not use SnakeYAML's load() method with untrusted data. Use safeConstruct() with a restricted set of types."
    elif "jackson" in sink_lower:
        return "EnableDefaultTyping is dangerous. Use @JsonTypeInfo with a custom TypeIdResolver instead."
    else:
        return (
            "Review the deserialization logic and ensure:\n"
            "  1. Type allow-lists are enforced\n"
            "  2. Deserialization input is authenticated/integrity-checked\n"
            "  3. Alternative, safe serialization formats are used"
        )
