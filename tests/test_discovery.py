"""Tests for MCP scanner discovery module."""

import json
import os
import tempfile
from pathlib import Path

import pytest

from mcp_scanner.discovery import discover_servers, find_config_files, parse_mcp_config


class TestFindConfigFiles:
    def test_finds_mcp_json(self, tmp_path):
        config = tmp_path / "mcp.json"
        config.write_text('{"servers":{}}')
        result = find_config_files(str(tmp_path))
        assert str(config) in result

    def test_finds_dot_mcp_json(self, tmp_path):
        config = tmp_path / ".mcp.json"
        config.write_text('{"servers":{}}')
        result = find_config_files(str(tmp_path))
        assert str(config) in result

    def test_finds_vscode_mcp_json(self, tmp_path):
        vscode_dir = tmp_path / ".vscode"
        vscode_dir.mkdir()
        config = vscode_dir / "mcp.json"
        config.write_text('{"servers":{}}')
        result = find_config_files(str(tmp_path))
        assert str(config) in result

    def test_returns_empty_for_no_configs(self, tmp_path):
        result = find_config_files(str(tmp_path))
        assert result == []


class TestParseMcpConfig:
    def test_parse_standard_format(self, tmp_path):
        config = tmp_path / "mcp.json"
        config.write_text(json.dumps({
            "servers": {
                "test-server": {
                    "command": "npx",
                    "args": ["-y", "@example/server"],
                    "env": {"API_KEY": "test123"},
                }
            }
        }))
        servers = parse_mcp_config(str(config))
        assert len(servers) == 1
        assert servers[0].name == "test-server"
        assert servers[0].command == "npx"
        assert servers[0].args == ["-y", "@example/server"]

    def test_parse_mcpServers_format(self, tmp_path):
        config = tmp_path / "mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-server": {
                    "url": "https://example.com/mcp",
                }
            }
        }))
        servers = parse_mcp_config(str(config))
        assert len(servers) == 1
        assert servers[0].name == "my-server"
        assert servers[0].url == "https://example.com/mcp"

    def test_parse_vscode_settings_format(self, tmp_path):
        config = tmp_path / "settings.json"
        config.write_text(json.dumps({
            "editor.fontSize": 14,
            "mcp": {
                "servers": {
                    "embedded": {
                        "command": "node",
                        "args": ["server.js"],
                    }
                }
            }
        }))
        servers = parse_mcp_config(str(config))
        assert len(servers) == 1
        assert servers[0].name == "embedded"

    def test_parse_invalid_json(self, tmp_path):
        config = tmp_path / "mcp.json"
        config.write_text("not valid json {{{")
        servers = parse_mcp_config(str(config))
        assert servers == []

    def test_parse_missing_file(self):
        servers = parse_mcp_config("/nonexistent/path.json")
        assert servers == []

    def test_parse_multiple_servers(self, tmp_path):
        config = tmp_path / "mcp.json"
        config.write_text(json.dumps({
            "servers": {
                "server-a": {"command": "npx", "args": ["-y", "@example/a"]},
                "server-b": {"url": "https://b.example.com/mcp"},
                "server-c": {"command": "python", "args": ["server.py"]},
            }
        }))
        servers = parse_mcp_config(str(config))
        assert len(servers) == 3
        names = {s.name for s in servers}
        assert names == {"server-a", "server-b", "server-c"}


class TestDiscoverServers:
    def test_discover_from_directory(self, tmp_path):
        config = tmp_path / "mcp.json"
        config.write_text(json.dumps({
            "servers": {
                "discovered": {"command": "node", "args": ["index.js"]},
            }
        }))
        servers = discover_servers(str(tmp_path))
        assert len(servers) == 1
        assert servers[0].name == "discovered"

    def test_discover_from_config_data(self):
        data = {
            "servers": {
                "direct": {"command": "python", "args": ["app.py"]},
            }
        }
        servers = discover_servers(".", config_data=data)
        assert len(servers) == 1
        assert servers[0].name == "direct"
        assert servers[0].source_file == "<provided>"
