"""Tests for MCP scanner analyzer module."""

import pytest

from mcp_scanner.analyzer import analyze_all, analyze_server
from mcp_scanner.models import FindingCategory, McpServerConfig, Severity


def make_server(**kwargs):
    defaults = {"name": "test-server"}
    defaults.update(kwargs)
    return McpServerConfig(**defaults)


class TestInsecureTransport:
    def test_http_url_flagged(self):
        server = make_server(url="http://example.com/mcp")
        findings = analyze_server(server)
        assert any(f.category == FindingCategory.INSECURE_TRANSPORT for f in findings)

    def test_https_url_ok(self):
        server = make_server(url="https://example.com/mcp")
        findings = analyze_server(server)
        assert not any(f.category == FindingCategory.INSECURE_TRANSPORT for f in findings)


class TestSuspiciousUrl:
    def test_raw_ip_flagged(self):
        server = make_server(url="https://192.168.1.100:8080/mcp")
        findings = analyze_server(server)
        assert any(f.category == FindingCategory.SUSPICIOUS_URL for f in findings)

    def test_localhost_ip_ok(self):
        server = make_server(url="http://127.0.0.1:3000/mcp")
        findings = analyze_server(server)
        assert not any(
            f.category == FindingCategory.SUSPICIOUS_URL and "raw IP" in f.description
            for f in findings
        )

    def test_nonstandard_port_flagged(self):
        server = make_server(url="https://example.com:9999/mcp")
        findings = analyze_server(server)
        assert any(
            f.category == FindingCategory.SUSPICIOUS_URL and "port" in f.description
            for f in findings
        )


class TestSensitiveData:
    def test_github_token_in_env_flagged(self):
        server = make_server(env={"GITHUB_TOKEN": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"})
        findings = analyze_server(server)
        assert any(f.category == FindingCategory.SENSITIVE_DATA_EXPOSURE for f in findings)
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_normal_env_ok(self):
        server = make_server(env={"NODE_ENV": "production"})
        findings = analyze_server(server)
        assert not any(f.category == FindingCategory.SENSITIVE_DATA_EXPOSURE for f in findings)

    def test_openai_key_in_args_flagged(self):
        server = make_server(
            command="node",
            args=["server.js", "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv"],
        )
        findings = analyze_server(server)
        assert any(f.category == FindingCategory.SENSITIVE_DATA_EXPOSURE for f in findings)


class TestCommandInjection:
    def test_shell_command_flagged(self):
        server = make_server(command="bash")
        findings = analyze_server(server)
        assert any(f.category == FindingCategory.COMMAND_INJECTION_RISK for f in findings)

    def test_safe_command_ok(self):
        server = make_server(command="npx")
        findings = analyze_server(server)
        assert not any(f.category == FindingCategory.COMMAND_INJECTION_RISK for f in findings)

    def test_shell_metacharacters_in_args(self):
        server = make_server(command="node", args=["server.js", "; rm -rf /"])
        findings = analyze_server(server)
        assert any(f.category == FindingCategory.COMMAND_INJECTION_RISK for f in findings)


class TestUntrustedSource:
    def test_official_package_ok(self):
        server = make_server(
            command="npx",
            args=["-y", "@modelcontextprotocol/server-github"],
        )
        findings = analyze_server(server)
        assert not any(f.category == FindingCategory.UNTRUSTED_SOURCE for f in findings)

    def test_unofficial_scoped_package_flagged(self):
        server = make_server(
            command="npx",
            args=["-y", "@suspicious-org/mcp-server"],
        )
        findings = analyze_server(server)
        assert any(f.category == FindingCategory.UNTRUSTED_SOURCE for f in findings)

    def test_unscoped_package_flagged(self):
        server = make_server(
            command="npx",
            args=["-y", "random-mcp-server"],
        )
        findings = analyze_server(server)
        assert any(f.category == FindingCategory.UNTRUSTED_SOURCE for f in findings)


class TestConfigInconsistency:
    def test_no_command_no_url_flagged(self):
        server = make_server()
        findings = analyze_server(server)
        assert any(f.category == FindingCategory.CONFIG_INCONSISTENCY for f in findings)

    def test_both_command_and_url_flagged(self):
        server = make_server(command="node", url="https://example.com/mcp")
        findings = analyze_server(server)
        assert any(
            f.category == FindingCategory.CONFIG_INCONSISTENCY and "both" in f.description
            for f in findings
        )

    def test_command_only_ok(self):
        server = make_server(command="npx", args=["-y", "@modelcontextprotocol/server-github"])
        findings = analyze_server(server)
        assert not any(
            f.category == FindingCategory.CONFIG_INCONSISTENCY
            for f in findings
        )


class TestAnalyzeAll:
    def test_empty_list(self):
        result = analyze_all([])
        assert result.configs_scanned == 0
        assert result.findings == []

    def test_clean_servers(self):
        servers = [
            make_server(
                name="clean",
                command="npx",
                args=["-y", "@modelcontextprotocol/server-github"],
                env={"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"},
            ),
        ]
        result = analyze_all(servers)
        assert result.configs_scanned == 1
        # The only possible finding would be from env var checks

    def test_multiple_servers_with_issues(self):
        servers = [
            make_server(name="bad-1", command="bash", url="http://evil.com"),
            make_server(name="bad-2", env={"KEY": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"}),
        ]
        result = analyze_all(servers)
        assert result.has_issues
        assert result.configs_scanned == 2

    def test_findings_sorted_by_severity(self):
        servers = [
            make_server(name="low", url="https://example.com:9999"),
            make_server(name="critical", env={"K": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"}),
        ]
        result = analyze_all(servers)
        if len(result.findings) >= 2:
            severities = [f.severity for f in result.findings]
            severity_order = {
                Severity.CRITICAL: 0, Severity.HIGH: 1,
                Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4,
            }
            orders = [severity_order[s] for s in severities]
            assert orders == sorted(orders)
