"""Data models for MCP scanner results."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(Enum):
    """Severity levels for findings."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingCategory(Enum):
    """Categories of security findings."""
    AUTH_MISSING = "Missing Authentication"
    SUSPICIOUS_URL = "Suspicious URL"
    INSECURE_TRANSPORT = "Insecure Transport"
    EXCESSIVE_PERMISSIONS = "Excessive Permissions"
    CONFIG_INCONSISTENCY = "Configuration Inconsistency"
    KNOWN_VULNERABLE = "Known Vulnerable Version"
    UNTRUSTED_SOURCE = "Untrusted Source"
    SENSITIVE_DATA_EXPOSURE = "Sensitive Data Exposure"
    COMMAND_INJECTION_RISK = "Command Injection Risk"


@dataclass
class Finding:
    """A single security finding from the scan."""
    category: FindingCategory
    severity: Severity
    server_name: str
    description: str
    recommendation: str
    config_path: Optional[str] = None
    evidence: Optional[str] = None


@dataclass
class McpServerConfig:
    """Represents a parsed MCP server configuration."""
    name: str
    command: Optional[str] = None
    args: list = field(default_factory=list)
    env: dict = field(default_factory=dict)
    url: Optional[str] = None
    transport: Optional[str] = None
    source_file: Optional[str] = None


@dataclass
class ScanResult:
    """Complete scan result."""
    configs_scanned: int = 0
    findings: list = field(default_factory=list)
    servers: list = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def has_issues(self) -> bool:
        return len(self.findings) > 0
