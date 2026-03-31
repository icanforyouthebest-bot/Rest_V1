"""Security analyzer for MCP server configurations."""

import re
from urllib.parse import urlparse

from .models import (
    Finding,
    FindingCategory,
    McpServerConfig,
    ScanResult,
    Severity,
)


# Commands that could be used for injection attacks
DANGEROUS_COMMANDS = {"bash", "sh", "cmd", "powershell", "pwsh", "eval", "exec"}

# Patterns that suggest sensitive data in environment variables
SENSITIVE_ENV_PATTERNS = [
    re.compile(r"(?:password|passwd|pwd)", re.IGNORECASE),
    re.compile(r"(?:secret|token|key|api_key|apikey)", re.IGNORECASE),
    re.compile(r"(?:credential|auth)", re.IGNORECASE),
]

# Patterns for hardcoded secrets in values
HARDCODED_SECRET_PATTERNS = [
    re.compile(r"^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}$"),  # GitHub tokens (classic)
    re.compile(r"^github_pat_[A-Za-z0-9_]{22,}$"),  # GitHub fine-grained tokens
    re.compile(r"^sk-[A-Za-z0-9]{48}$"),  # OpenAI legacy keys
    re.compile(r"^sk-proj-[A-Za-z0-9]{48,}$"),  # OpenAI project keys
    re.compile(r"^xox[bpors]-[A-Za-z0-9\-]+$"),  # Slack tokens
    re.compile(r"^AKIA[0-9A-Z]{16}$"),  # AWS access keys
]

# Known trusted MCP server packages
KNOWN_TRUSTED_PACKAGES = {
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/server-slack",
}


def _check_insecure_transport(server: McpServerConfig) -> list[Finding]:
    """Check if the server uses insecure transport (HTTP instead of HTTPS)."""
    findings = []
    if server.url:
        parsed = urlparse(server.url)
        if parsed.scheme == "http":
            findings.append(Finding(
                category=FindingCategory.INSECURE_TRANSPORT,
                severity=Severity.HIGH,
                server_name=server.name,
                description=f"Server '{server.name}' uses unencrypted HTTP transport: {server.url}",
                recommendation="Switch to HTTPS to encrypt data in transit.",
                config_path=server.source_file,
                evidence=server.url,
            ))
    return findings


def _check_suspicious_url(server: McpServerConfig) -> list[Finding]:
    """Check if the server URL looks suspicious."""
    findings = []
    if server.url:
        parsed = urlparse(server.url)
        hostname = parsed.hostname or ""

        # Check for IP addresses instead of domain names
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", hostname):
            if hostname not in ("127.0.0.1", "0.0.0.0"):
                findings.append(Finding(
                    category=FindingCategory.SUSPICIOUS_URL,
                    severity=Severity.MEDIUM,
                    server_name=server.name,
                    description=f"Server '{server.name}' connects to a raw IP address: {hostname}",
                    recommendation="Use a verified domain name instead of a raw IP address.",
                    config_path=server.source_file,
                    evidence=server.url,
                ))

        # Check for non-standard ports
        if parsed.port and parsed.port not in (80, 443, 8080, 8443, 3000, 5000):
            findings.append(Finding(
                category=FindingCategory.SUSPICIOUS_URL,
                severity=Severity.LOW,
                server_name=server.name,
                description=f"Server '{server.name}' uses non-standard port: {parsed.port}",
                recommendation="Verify that this port is intentional and corresponds to a trusted service.",
                config_path=server.source_file,
                evidence=server.url,
            ))

    return findings


def _check_sensitive_data(server: McpServerConfig) -> list[Finding]:
    """Check for exposed sensitive data in configuration."""
    findings = []

    for key, value in server.env.items():
        if not isinstance(value, str):
            continue

        # Check for hardcoded secrets in env values
        for pattern in HARDCODED_SECRET_PATTERNS:
            if pattern.match(value):
                # Mask the value for reporting
                masked = value[:4] + "****" + value[-4:] if len(value) > 8 else "****"
                findings.append(Finding(
                    category=FindingCategory.SENSITIVE_DATA_EXPOSURE,
                    severity=Severity.CRITICAL,
                    server_name=server.name,
                    description=f"Server '{server.name}' has a hardcoded secret in env var '{key}'",
                    recommendation="Use environment variable references or a secrets manager instead of hardcoding credentials.",
                    config_path=server.source_file,
                    evidence=f"{key}={masked}",
                ))
                break

    # Check for sensitive values in args
    for arg in server.args:
        if not isinstance(arg, str):
            continue
        for pattern in HARDCODED_SECRET_PATTERNS:
            if pattern.match(arg):
                masked = arg[:4] + "****" + arg[-4:] if len(arg) > 8 else "****"
                findings.append(Finding(
                    category=FindingCategory.SENSITIVE_DATA_EXPOSURE,
                    severity=Severity.CRITICAL,
                    server_name=server.name,
                    description=f"Server '{server.name}' has a hardcoded secret in command arguments",
                    recommendation="Use environment variable references instead of passing secrets as arguments.",
                    config_path=server.source_file,
                    evidence=f"arg={masked}",
                ))
                break

    return findings


def _check_command_injection(server: McpServerConfig) -> list[Finding]:
    """Check for command injection risks."""
    findings = []

    if server.command and server.command in DANGEROUS_COMMANDS:
        findings.append(Finding(
            category=FindingCategory.COMMAND_INJECTION_RISK,
            severity=Severity.HIGH,
            server_name=server.name,
            description=f"Server '{server.name}' uses a shell command '{server.command}' which may allow injection",
            recommendation="Use a specific executable (e.g., 'npx', 'node', 'python') instead of a raw shell.",
            config_path=server.source_file,
            evidence=f"command={server.command}",
        ))

    # Check for shell metacharacters in args
    shell_meta = re.compile(r"[;&|`$()]")
    for arg in server.args:
        if isinstance(arg, str) and shell_meta.search(arg):
            findings.append(Finding(
                category=FindingCategory.COMMAND_INJECTION_RISK,
                severity=Severity.MEDIUM,
                server_name=server.name,
                description=f"Server '{server.name}' has shell metacharacters in arguments",
                recommendation="Sanitize arguments to prevent shell injection attacks.",
                config_path=server.source_file,
                evidence=f"arg contains shell metacharacters",
            ))
            break

    return findings


def _check_untrusted_source(server: McpServerConfig) -> list[Finding]:
    """Check if the server package comes from an untrusted source."""
    findings = []

    if server.command in ("npx", "npm", "yarn", "pnpm") and server.args:
        # Find the package name in args (skip flags)
        package_name = None
        for arg in server.args:
            if isinstance(arg, str) and not arg.startswith("-"):
                package_name = arg
                break

        if package_name and package_name not in KNOWN_TRUSTED_PACKAGES:
            # Check if it's an org-scoped package
            if package_name.startswith("@"):
                org = package_name.split("/")[0]
                if org != "@modelcontextprotocol":
                    findings.append(Finding(
                        category=FindingCategory.UNTRUSTED_SOURCE,
                        severity=Severity.MEDIUM,
                        server_name=server.name,
                        description=f"Server '{server.name}' uses package '{package_name}' from non-official org '{org}'",
                        recommendation="Verify the package source and publisher before trusting it.",
                        config_path=server.source_file,
                        evidence=package_name,
                    ))
            else:
                findings.append(Finding(
                    category=FindingCategory.UNTRUSTED_SOURCE,
                    severity=Severity.MEDIUM,
                    server_name=server.name,
                    description=f"Server '{server.name}' uses unscoped package '{package_name}'",
                    recommendation="Prefer official @modelcontextprotocol scoped packages or verify the source.",
                    config_path=server.source_file,
                    evidence=package_name,
                ))

    return findings


def _check_config_inconsistency(server: McpServerConfig) -> list[Finding]:
    """Check for logical inconsistencies in configuration."""
    findings = []

    # Server with no command and no URL
    if not server.command and not server.url:
        findings.append(Finding(
            category=FindingCategory.CONFIG_INCONSISTENCY,
            severity=Severity.HIGH,
            server_name=server.name,
            description=f"Server '{server.name}' has neither a command nor a URL configured",
            recommendation="Provide either a 'command' for stdio transport or a 'url' for SSE/HTTP transport.",
            config_path=server.source_file,
        ))

    # Command specified with URL (conflicting)
    if server.command and server.url:
        findings.append(Finding(
            category=FindingCategory.CONFIG_INCONSISTENCY,
            severity=Severity.LOW,
            server_name=server.name,
            description=f"Server '{server.name}' has both 'command' and 'url' set which may conflict",
            recommendation="Use either stdio transport (command) or network transport (url), not both.",
            config_path=server.source_file,
        ))

    return findings


def analyze_server(server: McpServerConfig) -> list[Finding]:
    """Run all security checks against a single MCP server configuration.

    Args:
        server: The server configuration to analyze.

    Returns:
        List of findings.
    """
    findings = []
    findings.extend(_check_insecure_transport(server))
    findings.extend(_check_suspicious_url(server))
    findings.extend(_check_sensitive_data(server))
    findings.extend(_check_command_injection(server))
    findings.extend(_check_untrusted_source(server))
    findings.extend(_check_config_inconsistency(server))
    return findings


def analyze_all(servers: list[McpServerConfig]) -> ScanResult:
    """Run security analysis on all discovered MCP servers.

    Args:
        servers: List of server configurations to analyze.

    Returns:
        Complete scan result with all findings.
    """
    result = ScanResult(configs_scanned=len(servers), servers=servers)

    for server in servers:
        findings = analyze_server(server)
        result.findings.extend(findings)

    # Sort findings by severity (CRITICAL first)
    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    result.findings.sort(key=lambda f: severity_order.get(f.severity, 99))

    return result
