"""Discover MCP configuration files from standard locations."""

import json
import os
from pathlib import Path
from typing import Optional

from .models import McpServerConfig


# Standard locations where MCP configs may be found
STANDARD_CONFIG_FILENAMES = [
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
    ".vscode/mcp.json",
    ".vscode/settings.json",
    ".cursor/mcp.json",
]


def find_config_files(search_dir: str) -> list[str]:
    """Find MCP configuration files in a directory tree.

    Args:
        search_dir: Root directory to search.

    Returns:
        List of absolute paths to discovered config files.
    """
    found = []
    search_path = Path(search_dir).resolve()

    for filename in STANDARD_CONFIG_FILENAMES:
        candidate = search_path / filename
        if candidate.is_file():
            found.append(str(candidate))

    # Also search for any *.mcp.json files recursively (up to 3 levels)
    for depth in range(4):
        pattern = "/".join(["*"] * depth + ["*.mcp.json"]) if depth > 0 else "*.mcp.json"
        for match in search_path.glob(pattern):
            path_str = str(match)
            if path_str not in found and match.is_file():
                found.append(path_str)

    return found


def parse_mcp_config(config_path: str) -> list[McpServerConfig]:
    """Parse an MCP configuration file and extract server definitions.

    Args:
        config_path: Path to the configuration file.

    Returns:
        List of McpServerConfig objects parsed from the file.
    """
    servers = []

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return servers

    # Handle VS Code settings.json format
    if "mcp" in data and isinstance(data["mcp"], dict):
        data = data["mcp"]

    # Handle {"servers": {...}} format
    servers_data = data.get("servers", data.get("mcpServers", {}))
    if not isinstance(servers_data, dict):
        return servers

    for name, config in servers_data.items():
        if not isinstance(config, dict):
            continue

        server = McpServerConfig(
            name=name,
            command=config.get("command"),
            args=config.get("args", []),
            env=config.get("env", {}),
            url=config.get("url"),
            transport=config.get("transport"),
            source_file=config_path,
        )
        servers.append(server)

    return servers


def discover_servers(search_dir: str, config_data: Optional[dict] = None) -> list[McpServerConfig]:
    """Discover all MCP server configurations.

    Args:
        search_dir: Directory to search for config files.
        config_data: Optional raw config dict to parse directly.

    Returns:
        List of all discovered MCP server configurations.
    """
    all_servers = []

    if config_data is not None:
        # Parse directly provided config data
        servers_data = config_data.get("servers", config_data.get("mcpServers", {}))
        if isinstance(servers_data, dict):
            for name, config in servers_data.items():
                if isinstance(config, dict):
                    server = McpServerConfig(
                        name=name,
                        command=config.get("command"),
                        args=config.get("args", []),
                        env=config.get("env", {}),
                        url=config.get("url"),
                        transport=config.get("transport"),
                        source_file="<provided>",
                    )
                    all_servers.append(server)
    else:
        config_files = find_config_files(search_dir)
        for config_file in config_files:
            servers = parse_mcp_config(config_file)
            all_servers.extend(servers)

    return all_servers
