#!/usr/bin/env python3
"""
CySword MCP Client
Enhanced client for communicating with the CySword AI API Server.
"""

import sys
import logging
import requests
import time
from typing import Dict, Any, Optional

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="[CySword MCP] %(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stderr)
    ]
)

logger = logging.getLogger(__name__)

# Default configuration
DEFAULT_CySword_SERVER = "http://127.0.0.1:9955"  # Default CySword server URL
DEFAULT_REQUEST_TIMEOUT = 300  # 5 minutes default timeout for API requests
MAX_RETRIES = 3  # Maximum number of retries for connection attempts

class CySwordColors:
    """Matched simple output colors."""
    RED = ''
    GREEN = ''
    YELLOW = ''
    BLUE = ''
    MAGENTA = ''
    CYAN = ''
    WHITE = ''
    MATRIX_GREEN = ''
    NEON_BLUE = ''
    ELECTRIC_PURPLE = ''
    CYBER_ORANGE = ''
    HACKER_RED = ''
    TERMINAL_GRAY = ''
    BRIGHT_WHITE = ''
    RESET = ''
    BOLD = ''
    DIM = ''
    BLOOD_RED = ''
    CRIMSON = ''
    DARK_RED = ''
    FIRE_RED = ''
    ROSE_RED = ''
    BURGUNDY = ''
    SCARLET = ''
    RUBY = ''
    HIGHLIGHT_RED = ''
    HIGHLIGHT_YELLOW = ''
    HIGHLIGHT_GREEN = ''
    HIGHLIGHT_BLUE = ''
    HIGHLIGHT_PURPLE = ''
    SUCCESS = ''
    WARNING = ''
    ERROR = ''
    CRITICAL = ''
    INFO = ''
    DEBUG = ''
    VULN_CRITICAL = ''
    VULN_HIGH = ''
    VULN_MEDIUM = ''
    VULN_LOW = ''
    VULN_INFO = ''
    TOOL_RUNNING = ''
    TOOL_SUCCESS = ''
    TOOL_FAILED = ''
    TOOL_TIMEOUT = ''
    TOOL_RECOVERY = ''

# Backward compatibility alias
Colors = CySwordColors

class CySwordClient:
    """Enhanced client for communicating with the CySword AI API Server"""

    def __init__(self, server_url: str, timeout: int = DEFAULT_REQUEST_TIMEOUT):
        """
        Initialize the CySword AI Client

        Args:
            server_url: URL of the CySword AI API Server
            timeout: Request timeout in seconds
        """
        self.server_url = server_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()

        # Try to connect to server with retries
        connected = False
        for i in range(MAX_RETRIES):
            try:
                logger.info(f"🔗 Attempting to connect to CySword AI API at {server_url} (attempt {i+1}/{MAX_RETRIES})")
                test_response = self.session.get(f"{self.server_url}/health", timeout=5)
                test_response.raise_for_status()
                health_check = test_response.json()
                connected = True
                logger.info(f"🎯 Successfully connected to CySword AI API Server at {server_url}")
                logger.info(f"🏥 Server health status: {health_check.get('status', 'unknown')}")
                logger.info(f"📊 Server version: {health_check.get('version', 'unknown')}")
                
                # Proactive tool health report
                category_stats = health_check.get("category_stats", {})
                if category_stats:
                    logger.info("🛠️  Tool Inventory Status:")
                    for category, stats in category_stats.items():
                        total = stats.get("total", 0)
                        available = stats.get("available", 0)
                        status_char = "✅" if available == total else "⚠️" if available > 0 else "❌"
                        logger.info(f"   {status_char} {category.capitalize().replace('_', ' '):<15}: {available}/{total} available")
                    
                    total_avail = health_check.get("total_tools_available", 0)
                    total_count = health_check.get("total_tools_count", 0)
                    logger.info(f"📈 Total Tools: {total_avail}/{total_count} operational")
                break
            except requests.exceptions.ConnectionError:
                logger.warning(f"🔌 Connection refused to {server_url}. Make sure the CySword AI server is running.")
                time.sleep(2)
            except Exception as e:
                logger.warning(f"⚠️  Connection test failed: {str(e)}")
                time.sleep(2)

        if not connected:
            error_msg = f"Failed to establish connection to CySword AI API Server at {server_url} after {MAX_RETRIES} attempts"
            logger.error(error_msg)

    def safe_get(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Perform a GET request with optional query parameters."""
        if params is None:
            params = {}
        url = f"{self.server_url}/{endpoint}"
        try:
            logger.debug(f"📡 GET {url} with params: {params}")
            response = self.session.get(url, params=params, timeout=self.timeout)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.error(f"🚫 Request failed: {str(e)}")
            return {"error": str(e), "success": False}

    def safe_post(self, endpoint: str, json_data: Dict[str, Any]) -> Dict[str, Any]:
        """Perform a POST request with JSON data."""
        url = f"{self.server_url}/{endpoint}"
        try:
            logger.debug(f"📡 POST {url} with data: {json_data}")
            response = self.session.post(url, json=json_data, timeout=self.timeout)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.error(f"🚫 Request failed: {str(e)}")
            return {"error": str(e), "success": False}

    def execute_command(self, command: str, use_cache: bool = True) -> Dict[str, Any]:
        """Execute a generic command on the CySword server"""
        return self.safe_post("api/command", {"command": command, "use_cache": use_cache})

    def check_health(self) -> Dict[str, Any]:
        """Check the health of the CySword AI API Server"""
        return self.safe_get("health")
