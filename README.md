# MCP Configuration Security Scanner

掃描並分析 MCP（Model Context Protocol）伺服器配置中的安全問題和不一致之處。

## 功能

- **自動發現** - 掃描標準位置的 MCP 配置文件（`mcp.json`、`.vscode/mcp.json`、`.cursor/mcp.json` 等）
- **安全分析** - 檢測以下問題：
  - 🔴 **硬編碼密鑰** - 在配置中暴露的 API 金鑰、Token 等敏感資料
  - 🟠 **不安全傳輸** - 使用 HTTP 而非 HTTPS
  - 🟠 **命令注入風險** - 使用 shell 命令或包含 shell 元字符
  - 🟡 **不受信任的來源** - 非官方的 MCP 套件
  - 🟡 **可疑 URL** - 原始 IP 地址、非標準端口
  - 🔵 **配置不一致** - 衝突或缺失的設定
- **報告生成** - 文字和 JSON 格式的詳細報告，識別風險最高的伺服器

## 安裝

```bash
pip install pytest  # 用於運行測試
```

## 使用方式

### 掃描當前目錄
```bash
python -m mcp_scanner
```

### 掃描指定目錄
```bash
python -m mcp_scanner /path/to/project
```

### JSON 格式輸出
```bash
python -m mcp_scanner --format json
```

### 嚴格模式（發現 HIGH/CRITICAL 問題時回傳非零退出碼）
```bash
python -m mcp_scanner --strict
```

### 輸出到檔案
```bash
python -m mcp_scanner --output report.txt
```

## 範例

掃描 `examples/` 目錄中包含一個有多個安全問題的範例配置：

```bash
python -m mcp_scanner examples/
```

## 運行測試

```bash
python -m pytest tests/ -v
```

## 專案結構

```
mcp_scanner/
├── __init__.py      # 套件定義
├── __main__.py      # CLI 入口
├── models.py        # 資料模型
├── discovery.py     # MCP 配置檔發現
├── analyzer.py      # 安全分析引擎
└── reporter.py      # 報告生成
tests/
├── test_discovery.py
├── test_analyzer.py
└── test_reporter.py
examples/
└── mcp.json         # 範例配置（包含刻意的安全問題）
```
