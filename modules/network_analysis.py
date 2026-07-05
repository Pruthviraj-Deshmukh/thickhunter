"""
Network Communication Analysis
===============================

Analyses the network communication patterns of thick client applications:
  - Proxy awareness detection (can we intercept traffic?)
  - TLS / SSL validation assessment
  - Custom binary protocol detection
  - Hardcoded server endpoints detection
  - Port scanning for backend services
"""

import re
import os
import socket
from pathlib import Path
from ..core.colors import (
    info, success, warning, error, critical, heading, sub_heading,
    bullet, prompt_input, prompt_yes_no, confirm_proceed, print_table
)
from ..core.utils import find_files, search_in_file, is_windows, run_tool


# ── Common patterns for hardcoded endpoints ────────────────────────

ENDPOINT_PATTERNS = [
    (r"(https?://[A-Za-z0-9._-]+(?::\d+)?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]*)?)", "URL/Endpoint"),
    (r"(tcp://[A-Za-z0-9._-]+:\d+)", "TCP endpoint"),
    (r"(udp://[A-Za-z0-9._-]+:\d+)", "UDP endpoint"),
    (r"(net\\.tcp://[A-Za-z0-9._-]+:\d+)", "WCF net.tcp endpoint"),
    (r"(net\\.pipe://[A-Za-z0-9._-]+)", "WCF Named Pipe"),
    (r"(net\\.msmq://[A-Za-z0-9._-]+)", "WCF MSMQ"),
    (r"(rmi://[A-Za-z0-9._-]+:\d+)", "RMI endpoint"),
    (r"(ldap[s]?://[A-Za-z0-9._-]+(?::\d+)?)", "LDAP endpoint"),
    (r"(jdbc:[A-Za-z0-9._-]+://[A-Za-z0-9._-]+(?::\d+)?(?:/[A-Za-z0-9._-]+)?)", "JDBC URL"),
    (r"(mongodb[s]?://[A-Za-z0-9._-]+(?::\d+)?)", "MongoDB URL"),
    (r"(redis://[A-Za-z0-9._-]+(?::\d+)?)", "Redis URL"),
    (r"(rabbitmq://[A-Za-z0-9._-]+(?::\d+)?)", "RabbitMQ URL"),
    (r"Server\s*=\s*['\"]?([A-Za-z0-9._-]+(?::\d+)?)", "SQL Server host"),
    (r"Data Source\s*=\s*['\"]?([A-Za-z0-9._-]+(?::\d+)?)", "Data Source / DB host"),
]

WEAK_SSL_PATTERNS = [
    (r"ServicePointManager\.ServerCertificateValidationCallback\s*=\s*delegate\s*{\s*return\s*true", "Disabled certificate validation"),
    (r"ServerCertificateValidationCallback\s*=\s*\{\s*return\s*true", "Disabled cert validation (lambda)"),
    (r"SslProtocols\.None", "No SSL protocol specified"),
    (r"RemoteCertificateValidationCallback.*return\s*true", "Accept all certificates"),
    (r"TrustManager[^=]*=\s*true", "Trust all managers"),
    (r"checkValidity\(\)\s*{\s*return\s*true", "Bypass certificate validation"),
    (r"ALLOW_ALL_HOSTNAME_VERIFIER", "Allow all hostname verifier"),
    (r"setHostnameVerifier\(.*ALLOW_ALL", "Allow all hostnames"),
    (r"SSLSocketFactory\.getDefault\(\)", "Default SSL factory (no customization)"),
]


def analyze_network(target_dir, report=None):
    """
    Analyze the network communication of the thick client application.
    """
    heading("Network Communication Analysis")

    info("Thick clients often communicate with backend services. Analysing network")
    info("communication can reveal API endpoints, protocols, and security weaknesses.")

    # Phase 1: Proxy awareness
    sub_heading("Phase 1: Proxy Configuration & Interception")

    proxy_info = prompt_choice(
        "Is the application proxy-aware (uses system proxy settings)?",
        [
            "Yes — can use Burp Suite / OWASP ZAP directly",
            "No — need to force traffic through proxy (Proxifier/ProxyCap)",
            "Unsure — need to test",
        ],
        default="Unsure — need to test"
    )

    if "Yes" in proxy_info:
        success("Configure Burp Suite to listen on 127.0.0.1:8080 and set the system proxy.")
    elif "No" in proxy_info:
        info("Use one of these tools to redirect traffic:")
        print_table([
            ("Proxifier", "https://www.proxifier.com", "Redirects all traffic through a proxy"),
            ("ProxyCap", "https://www.proxycap.com", "Similar to Proxifier"),
            ("Echo Mirage", "Legacy proxy redirector", "Local proxy redirector"),
            ("mitmproxy", "https://mitmproxy.org", "Man-in-the-middle proxy (with transparent proxy mode)"),
        ], headers=["Tool", "URL", "Description"])
    else:
        info("To test proxy awareness:")
        bullet("1. Set system proxy to 127.0.0.1:8080 (Burp Suite)")
        bullet("2. Install Burp's CA certificate on the system")
        bullet("3. Launch the application and check Burp for traffic")
        bullet("4. No traffic? The app is NOT proxy-aware.")
        info("For non-proxy-aware apps, use Proxifier or ProxyCap as above.")

    if report:
        report.add_finding(
            title="Proxy Awareness Assessment",
            severity="info",
            description=f"Proxy awareness: {proxy_info}",
            detail="See analysis details for configuration guidance.",
            remediation="For non-proxy-aware apps, use Proxifier/ProxyCap. Always test with and without proxy.",
            category="Network Analysis - Proxy",
            evidence=[f"Proxy awareness: {proxy_info}"]
        )

    confirm_proceed()

    # Phase 2: SSL/TLS Validation
    sub_heading("Phase 2: SSL/TLS Validation Assessment")

    info("Checking for weak SSL/TLS validation patterns in source/config files...")
    weak_ssl_findings = []

    # Scan for weak SSL patterns
    for fp in find_files(target_dir, {".cs", ".java", ".config", ".xml", ".properties", ".json"}):
        try:
            content = fp.read_text(encoding="utf-8", errors="ignore")
            for pattern, desc in WEAK_SSL_PATTERNS:
                m = re.search(pattern, content, re.IGNORECASE)
                if m:
                    weak_ssl_findings.append({
                        "file": str(fp),
                        "description": desc,
                        "match": m.group(),
                        "context": content[max(0, m.start()-40):m.end()+40].replace("\n", " "),
                    })
        except Exception:
            pass

    if weak_ssl_findings:
        critical(f"Found {len(weak_ssl_findings)} weak SSL/TLS validation pattern(s)!")
        for f_item in weak_ssl_findings:
            critical(f"  {f_item['description']}")
            bullet(f"File: {f_item['file']}", indent=1)
            bullet(f"Match: {f_item['match'][:100]}", indent=1)

        if report:
            for f_item in weak_ssl_findings:
                report.add_finding(
                    title=f"Weak SSL/TLS Validation: {f_item['description']}",
                    severity="critical",
                    description=f"Insecure SSL/TLS certificate validation found allowing MITM attacks.",
                    detail=f"File: {f_item['file']}\nMatch: {f_item['match'][:100]}",
                    remediation="Remove custom certificate validation overrides. Use proper certificate pinning or validate against trusted CAs.",
                    category="Network Analysis - SSL/TLS",
                    evidence=[f"File: {f_item['file']}", f"Match: {f_item['match'][:200]}"]
                )
    else:
        success("No weak SSL/TLS validation patterns found in scanned files.")

    # Manual SSL check
    manual_ssl = prompt_yes_no("Do you want to test SSL/TLS validation manually?", default=True)
    if manual_ssl:
        host = prompt_input("Enter a hostname the app connects to (e.g., api.example.com)", default="")
        port = prompt_input("Enter the port (e.g., 443)", default="443")
        if host:
            info("Testing TLS connection...")
            try:
                context = socket.create_connection((host, int(port)), timeout=5)
                info(f"TCP connection to {host}:{port} successful.")
                bullet("For TLS validation test:")
                bullet("1. Use Burp Suite with a self-signed certificate")
                bullet("2. Configure Burp to listen on 127.0.0.1:8080")
                bullet("3. Redirect the app's traffic to Burp")
                bullet("4. If the app accepts the self-signed cert = INSECURE!")
                context.close()
            except Exception as e:
                warning(f"Cannot connect to {host}:{port}: {e}")
                info("The app may use a different host/port, or it may not be running.")

    confirm_proceed()

    # Phase 3: Hardcoded endpoints
    sub_heading("Phase 3: Hardcoded Endpoint Detection")

    info("Scanning source and configuration files for hardcoded endpoints...")
    endpoints = []

    for fp in find_files(target_dir, {".cs", ".java", ".config", ".xml", ".properties", ".json", ".yaml", ".yml", ".txt"}):
        try:
            content = fp.read_text(encoding="utf-8", errors="ignore")
            for pattern, desc in ENDPOINT_PATTERNS:
                for m in re.finditer(pattern, content, re.IGNORECASE):
                    endpoint = m.group(1)
                    # Filter out noise
                    if any(skip in endpoint.lower() for skip in ("example.com", "contoso", "microsoft.com", "localhost", "127.0.0.1")):
                        continue
                    endpoints.append({
                        "file": str(fp),
                        "endpoint": endpoint,
                        "type": desc,
                    })
        except Exception:
            pass

    # Deduplicate
    seen_endpoints = set()
    unique_endpoints = []
    for ep in endpoints:
        key = (ep["endpoint"], ep["type"])
        if key not in seen_endpoints:
            seen_endpoints.add(key)
            unique_endpoints.append(ep)

    if unique_endpoints:
        info(f"Found {len(unique_endpoints)} potential endpoint(s):")
        for ep in unique_endpoints:
            bullet(f"[{ep['type']}] {ep['endpoint']} (in {os.path.basename(ep['file'])})")

        if report:
            for ep in unique_endpoints:
                report.add_finding(
                    title=f"Endpoint Found: {ep['type']}",
                    severity="info",
                    description=f"Endpoint identified in application files.",
                    detail=f"Endpoint: {ep['endpoint']}\nFile: {ep['file']}",
                    remediation="Verify this endpoint is intended and secure. Check for hardcoded credentials in the connection.",
                    category="Network Analysis - Endpoints",
                    evidence=[f"Endpoint: {ep['endpoint']}", f"File: {ep['file']}"]
                )

        # Security check
        unencrypted = [ep for ep in unique_endpoints if ep['endpoint'].startswith('http://')]
        if unencrypted:
            warning("Unencrypted endpoints found (HTTP, not HTTPS):")
            for ep in unencrypted:
                bullet(ep['endpoint'])
                if report:
                    report.add_finding(
                        title="Unencrypted Communication Endpoint",
                        severity="high",
                        description=f"Unencrypted HTTP endpoint found: {ep['endpoint']}",
                        detail=f"Endpoint: {ep['endpoint']}\nFile: {ep['file']}",
                        remediation="Upgrade to HTTPS with TLS 1.2+.",
                        category="Network Analysis - Insecure Protocol",
                        evidence=[f"Endpoint: {ep['endpoint']}", f"File: {ep['file']}"]
                    )
    else:
        success("No obvious hardcoded endpoints found in scanned files.")
        info("Tip: The app may load endpoints from external configuration or a server at runtime.")

    confirm_proceed()

    # Phase 4: Protocol analysis
    sub_heading("Phase 4: Protocol Analysis")
    info("Consider analysing the network protocol used by the application:")
    print_table([
        ("HTTP/HTTPS", "Use Burp or ZAP to intercept and modify requests"),
        ("TCP Binary", "Use Wireshark to capture and analyse binary protocols"),
        ("TCP Binary", "Use a TCP proxy like 'bettercap' or 'mitmproxy' in transparent mode"),
        ("WCF / .NET Remoting", "Check for binary serialization over HTTP or TCP"),
        ("RMI (Java)", "Check for Java RMI (often on port 1099) — use 'rmiserv' or 'BaRMIe'"),
        ("CORBA / IIOP", "Check for CORBA — use 'corba-scan' tool"),
        ("gRPC", "Use grpcurl or BloomRPC to interact with gRPC endpoints"),
        ("Named Pipes", "Use pipelist.exe or Process Hacker to list named pipes"),
    ], headers=["Protocol", "Analysis Method"])

    info("Capture traffic with Wireshark and look for:")
    bullet("Non-standard ports that may indicate custom protocols")
    bullet("Binary protocols that require reverse engineering")
    bullet("Serialized data streams (.NET BinaryFormatter, Java ObjectOutputStream)")
    bullet("Unencrypted traffic (credentials, session tokens, data)")

    if report:
        report.add_finding(
            title="Network Protocol Analysis",
            severity="info",
            description="Network protocol analysis should be performed using external tools.",
            detail="Use Wireshark for packet capture, Burp Suite for HTTP/HTTPS interception.",
            remediation="Ensure all network communication uses strong encryption (TLS 1.2+). Check for proper certificate validation.",
            category="Network Analysis - Protocol",
            evidence=[]
        )

    confirm_proceed()
    return report
