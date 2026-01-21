# CySword AI - Advanced Security Automation

CySword AI is a comprehensive security automation platform designed for Bug Bounty hunting, CTF competitions, and advanced penetration testing. It integrates over 150+ security tools with an AI-driven decision engine to automate complex attack chains and reconnaissance workflows.

## 🚀 Quick Start

### Prerequisites
- Python 3.10+
- Linux (Kali Linux recommended for pre-installed tools)
- Chrome/Chromium (for Browser Agent)

### Installation
1. Clone the repository
2. Create and activate a virtual environment:
   ```bash
   python3 -m venv cysword_env
   source cysword_env/bin/activate
   ```
3. Install dependencies:
   ```bash
   python3 -m pip install -r requirements.txt
   ```

### Running the API Server
The API server provides the backend orchestration and tool integration.
```bash
python3 cysword_server.py
```

### Running the MCP Server
The Model Context Protocol (MCP) server allows AI agents to interact with CySword tools.
```bash
python3 cysword_mcp.py
```

## 🔌 MCP Integration

CySword supports the Model Context Protocol (MCP), allowing it to integrate seamlessly with AI agents.

> [!IMPORTANT]
> The **CySword API Server** (`cysword_server.py`) must be running for the MCP server to function, as it provides the underlying tool execution engine.

### Cline / VS Code
Add the following to your `cline_mcp_settings.json`:

```json
{
  "mcpServers": {
    "cysword": {
      "command": "/absolute/path/to/cysword/cysword_env/bin/python3",
      "args": ["/absolute/path/to/cysword/cysword_mcp.py"],
      "env": {
        "CYSWORD_SERVER_URL": "http://127.0.0.1:9955"
      },
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

### Claude Desktop
Add this to your `claude_desktop_config.json` (Mac: `~/Library/Application Support/Claude/claude_desktop_config.json` | Windows: `%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "cysword": {
      "command": "/absolute/path/to/cysword/cysword_env/bin/python3",
      "args": ["/absolute/path/to/cysword/cysword_mcp.py"]
    }
  }
}
```

### Cursor
1. Navigate to **Settings** -> **Features** -> **MCP**.
2. Click **+ Add New MCP Server**.
3. **Name**: `CySword`
4. **Type**: `command`
5. **Command**:
   ```bash
   /absolute/path/to/cysword/cysword_env/bin/python3 /absolute/path/to/cysword/cysword_mcp.py
   ```

## 🏗️ Project Architecture

The project is organized into a modular structure for better maintainability:

- **`src/`**: Core application logic
  - **`api/`**: Flask-based REST API endpoints for all security tools.
  - **`core/`**: Decision engine, error handling, and intelligent command execution.
  - **`intelligence/`**: AI-powered CVE management and exploit generation.
  - **`optimization/`**: Performance monitoring and parameter optimization.
  - **`process/`**: Advanced process pooling and resource management.
  - **`workflows/`**: Specialized Bug Bounty and CTF automation workflows.
- **`cysword_mcp_pkg/`**: Modularized MCP client implementation.
- **`cysword_server.py` & `cysword_mcp.py`**: Simplified entry points.

## 🛠️ Tool Arsenal

CySword integrates 150+ professional security tools across several categories:
- **Network & Recon**: nmap, masscan, amass, subfinder, rustscan,etc.. 
- **Web Security**: gobuster, nuclei, sqlmap, dalfox, katana,etc..
- **Exploitation**: metasploit, msfvenom, searchsploit,etc..
- **Binary & Forensics**: volatility, ghidra, radare2, binwalk,etc..
- **Cloud Security**: prowler, trivy, checkov, kube-hunter,etc..


## ⚖️ Legal Disclaimer

This tool is for **authorized security testing only**. Usage for unauthorized access is illegal and strictly prohibited. The developers assume no liability for misuse of this software.
