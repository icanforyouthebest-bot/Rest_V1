"""Report generation for MCP scan results."""

import json
from typing import TextIO

from .models import Finding, ScanResult, Severity


SEVERITY_ICONS = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}


def format_text_report(result: ScanResult) -> str:
    """Format scan results as a human-readable text report.

    Args:
        result: The scan result to format.

    Returns:
        Formatted text report string.
    """
    lines = []
    lines.append("=" * 70)
    lines.append("  MCP Configuration Security Scan Report")
    lines.append("=" * 70)
    lines.append("")
    lines.append(f"Servers scanned: {result.configs_scanned}")
    lines.append(f"Total findings:  {len(result.findings)}")
    lines.append(f"  Critical: {result.critical_count}")
    lines.append(f"  High:     {result.high_count}")
    lines.append("")

    if not result.findings:
        lines.append("✅ No security issues found. All configurations look clean.")
        lines.append("")
        return "\n".join(lines)

    lines.append("-" * 70)
    lines.append("  FINDINGS")
    lines.append("-" * 70)

    for i, finding in enumerate(result.findings, 1):
        icon = SEVERITY_ICONS.get(finding.severity, "")
        lines.append("")
        lines.append(f"  [{i}] {icon} {finding.severity.value}: {finding.category.value}")
        lines.append(f"      Server: {finding.server_name}")
        lines.append(f"      {finding.description}")
        if finding.evidence:
            lines.append(f"      Evidence: {finding.evidence}")
        if finding.config_path:
            lines.append(f"      File: {finding.config_path}")
        lines.append(f"      Fix: {finding.recommendation}")

    lines.append("")
    lines.append("-" * 70)
    lines.append("  SUMMARY BY SERVER")
    lines.append("-" * 70)

    # Group findings by server
    by_server: dict[str, list[Finding]] = {}
    for finding in result.findings:
        by_server.setdefault(finding.server_name, []).append(finding)

    for server_name, findings in by_server.items():
        crit = sum(1 for f in findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in findings if f.severity == Severity.HIGH)
        med = sum(1 for f in findings if f.severity == Severity.MEDIUM)
        low = sum(1 for f in findings if f.severity == Severity.LOW)

        status = "🔴 FAILING" if crit > 0 or high > 0 else "🟡 WARNING" if med > 0 else "🔵 INFO"
        lines.append(f"  {status} {server_name}: {len(findings)} issue(s) "
                      f"(C:{crit} H:{high} M:{med} L:{low})")

    # Identify the worst offender
    if by_server:
        worst_name = max(
            by_server,
            key=lambda s: sum(
                4 if f.severity == Severity.CRITICAL
                else 3 if f.severity == Severity.HIGH
                else 2 if f.severity == Severity.MEDIUM
                else 1
                for f in by_server[s]
            ),
        )
        lines.append("")
        lines.append(f"  ⚠️  Highest risk server: '{worst_name}'")
        lines.append(f"      This server has the most severe configuration issues.")

    lines.append("")
    lines.append("=" * 70)
    return "\n".join(lines)


def format_json_report(result: ScanResult) -> str:
    """Format scan results as JSON.

    Args:
        result: The scan result to format.

    Returns:
        JSON string of the report.
    """
    report = {
        "summary": {
            "servers_scanned": result.configs_scanned,
            "total_findings": len(result.findings),
            "critical": result.critical_count,
            "high": result.high_count,
        },
        "findings": [
            {
                "severity": f.severity.value,
                "category": f.category.value,
                "server": f.server_name,
                "description": f.description,
                "recommendation": f.recommendation,
                "evidence": f.evidence,
                "config_path": f.config_path,
            }
            for f in result.findings
        ],
        "servers": [
            {
                "name": s.name,
                "command": s.command,
                "url": s.url,
                "transport": s.transport,
                "source_file": s.source_file,
            }
            for s in result.servers
        ],
    }
    return json.dumps(report, indent=2, ensure_ascii=False)


def write_report(result: ScanResult, output: TextIO, fmt: str = "text") -> None:
    """Write a scan report to an output stream.

    Args:
        result: The scan result.
        output: Output stream to write to.
        fmt: Format - "text" or "json".
    """
    if fmt == "json":
        output.write(format_json_report(result))
    else:
        output.write(format_text_report(result))
    output.write("\n")
