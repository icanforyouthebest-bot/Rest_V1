"""CLI entry point for the MCP scanner."""

import argparse
import sys

from .analyzer import analyze_all
from .discovery import discover_servers
from .reporter import format_json_report, format_text_report


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="mcp_scanner",
        description="Scan MCP server configurations for security issues and inconsistencies.",
    )
    parser.add_argument(
        "directory",
        nargs="?",
        default=".",
        help="Directory to scan for MCP configuration files (default: current directory).",
    )
    parser.add_argument(
        "--format", "-f",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=None,
        help="Write report to a file instead of stdout.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any HIGH or CRITICAL findings exist.",
    )

    args = parser.parse_args()

    # Discover and analyze
    servers = discover_servers(args.directory)

    if not servers:
        print(f"No MCP server configurations found in '{args.directory}'.")
        print("Looked for: mcp.json, .mcp.json, .vscode/mcp.json, .vscode/settings.json, "
              ".cursor/mcp.json, and *.mcp.json files.")
        return 0

    result = analyze_all(servers)

    # Generate report
    if args.format == "json":
        report = format_json_report(result)
    else:
        report = format_text_report(result)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
            f.write("\n")
        print(f"Report written to {args.output}")
    else:
        print(report)

    if args.strict and (result.critical_count > 0 or result.high_count > 0):
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
