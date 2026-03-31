"""Tests for MCP scanner reporter module."""

import json

import pytest

from mcp_scanner.models import (
    Finding,
    FindingCategory,
    McpServerConfig,
    ScanResult,
    Severity,
)
from mcp_scanner.reporter import format_json_report, format_text_report


def make_finding(**kwargs):
    defaults = {
        "category": FindingCategory.INSECURE_TRANSPORT,
        "severity": Severity.HIGH,
        "server_name": "test-server",
        "description": "Test description",
        "recommendation": "Fix it",
    }
    defaults.update(kwargs)
    return Finding(**defaults)


class TestTextReport:
    def test_empty_report(self):
        result = ScanResult(configs_scanned=0)
        report = format_text_report(result)
        assert "No security issues found" in report

    def test_report_with_findings(self):
        result = ScanResult(
            configs_scanned=1,
            findings=[make_finding()],
            servers=[McpServerConfig(name="test-server", url="http://example.com")],
        )
        report = format_text_report(result)
        assert "HIGH" in report
        assert "test-server" in report
        assert "Insecure Transport" in report

    def test_report_shows_highest_risk(self):
        result = ScanResult(
            configs_scanned=2,
            findings=[
                make_finding(server_name="safe-ish", severity=Severity.LOW),
                make_finding(server_name="dangerous", severity=Severity.CRITICAL),
            ],
            servers=[
                McpServerConfig(name="safe-ish"),
                McpServerConfig(name="dangerous"),
            ],
        )
        report = format_text_report(result)
        assert "Highest risk server" in report
        assert "dangerous" in report


class TestJsonReport:
    def test_valid_json(self):
        result = ScanResult(configs_scanned=1, findings=[make_finding()])
        report = format_json_report(result)
        data = json.loads(report)
        assert data["summary"]["total_findings"] == 1

    def test_json_structure(self):
        result = ScanResult(
            configs_scanned=1,
            findings=[make_finding()],
            servers=[McpServerConfig(name="test", command="node")],
        )
        report = format_json_report(result)
        data = json.loads(report)
        assert "summary" in data
        assert "findings" in data
        assert "servers" in data
        assert data["summary"]["servers_scanned"] == 1
        assert len(data["findings"]) == 1
        assert data["findings"][0]["severity"] == "HIGH"
