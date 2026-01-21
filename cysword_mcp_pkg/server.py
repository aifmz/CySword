import logging
import sys
from mcp.server.fastmcp import FastMCP
from cysword_mcp_pkg.client import CySwordClient, CySwordColors
from cysword_mcp_pkg.tools import (
    register_system_tools,
    register_security_tools,
    register_cloud_tools,
    register_network_tools,
    register_recon_tools,
    register_exploit_tools,
    register_forensics_tools,
    register_binary_tools,
    register_intelligence_tools,
    register_workflow_tools
)

logger = logging.getLogger(__name__)

def setup_mcp_server(client: CySwordClient) -> FastMCP:
    """
    Set up the MCP server with all modular tool functions.

    Args:
        client: Initialized CySwordClient

    Returns:
        Configured FastMCP instance
    """
    logger.info("🛠️  Configuring FastMCP server...")
    mcp = FastMCP("CySword-ai-mcp")

    # Register all tool categories
    logger.info("📦 Registering modular tools...")
    register_system_tools(mcp, client, CySwordColors)
    register_security_tools(mcp, client, CySwordColors)
    register_cloud_tools(mcp, client, CySwordColors)
    register_network_tools(mcp, client, CySwordColors)
    register_recon_tools(mcp, client, CySwordColors)
    register_exploit_tools(mcp, client, CySwordColors)
    register_forensics_tools(mcp, client, CySwordColors)
    register_binary_tools(mcp, client, CySwordColors)
    register_intelligence_tools(mcp, client, CySwordColors)
    register_workflow_tools(mcp, client, CySwordColors)

    logger.info("✅ All tools registered successfully")
    return mcp
