#!/usr/bin/env python3
"""
CySword AI MCP Client - Entry Point
This script initializes the CySword AI MCP server by connecting to the backend API.
"""

import os
import sys
import argparse
import logging
from cysword_mcp_pkg.client import CySwordClient, CySwordColors, DEFAULT_CySword_SERVER
from cysword_mcp_pkg.server import setup_mcp_server

# Configure logging to stderr for MCP compatibility
logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    handlers=[logging.StreamHandler(sys.stderr)]
)
logger = logging.getLogger("cysword-mcp")

def print_banner():
    """Print the legal and version banner."""
    banner = f"""
{CySwordColors.FIRE_RED}╔══════════════════════════════════════════════════════════════════╗
║  {CySwordColors.BRIGHT_WHITE}CySword AI - Advanced Security Automation MCP Server{CySwordColors.FIRE_RED}            ║
║  {CySwordColors.DIM}Version 2.0.0-Refactored                                        {CySwordColors.FIRE_RED}║
╚══════════════════════════════════════════════════════════════════╝{CySwordColors.RESET}

{CySwordColors.WARNING}⚠️  LEGAL DISCLAIMER:
This tool is for authorized security testing only. 
Usage for unauthorized access is illegal and strictly prohibited.
The developers assume no liability for misuse.
{CySwordColors.RESET}"""
    print(banner, file=sys.stderr)

def main():
    parser = argparse.ArgumentParser(description="CySword AI MCP Client")
    parser.add_argument("--server-url", default=os.getenv("CYSWORD_SERVER_URL", DEFAULT_CySword_SERVER),
                        help=f"CySword AI API Server URL (default: {DEFAULT_CySword_SERVER})")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    print_banner()

    try:
        # Initialize the API client
        client = CySwordClient(server_url=args.server_url)
        
        # Setup the MCP server with all modular tools
        mcp = setup_mcp_server(client)
        
        # Run the server
        logger.info(f"{CySwordColors.SUCCESS}🚀 CySword AI MCP Server is ready!{CySwordColors.RESET}")
        mcp.run()
        
    except Exception as e:
        logger.critical(f"{CySwordColors.CRITICAL}❌ Failed to start CySword AI MCP Server: {str(e)}{CySwordColors.RESET}")
        sys.exit(1)

if __name__ == "__main__":
    main()
