from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

def register_recon_tools(mcp, CySword_client, CySwordColors):
    """Register reconnaissance and information gathering tools."""

    @mcp.tool()
    def amass_scan(domain: str, mode: str = "enum", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Amass for subdomain enumeration with enhanced logging.

        Args:
            domain: The target domain
            mode: Amass mode (enum, intel, viz)
            additional_args: Additional Amass arguments

        Returns:
            Subdomain enumeration results
        """
        data = {
            "domain": domain,
            "mode": mode,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Amass {mode}: {domain}")
        result = CySword_client.safe_post("api/tools/amass", data)
        if result.get("success"):
            logger.info(f"✅ Amass completed for {domain}")
        else:
            logger.error(f"❌ Amass failed for {domain}")
        return result

    @mcp.tool()
    def subfinder_scan(domain: str, silent: bool = True, all_sources: bool = False, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Subfinder for passive subdomain enumeration with enhanced logging.

        Args:
            domain: The target domain
            silent: Run in silent mode
            all_sources: Use all sources
            additional_args: Additional Subfinder arguments

        Returns:
            Passive subdomain enumeration results
        """
        data = {
            "domain": domain,
            "silent": silent,
            "all_sources": all_sources,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Subfinder: {domain}")
        result = CySword_client.safe_post("api/tools/subfinder", data)
        if result.get("success"):
            logger.info(f"✅ Subfinder completed for {domain}")
        else:
            logger.error(f"❌ Subfinder failed for {domain}")
        return result

    @mcp.tool()
    def autorecon_comprehensive(target: str, output_dir: str = "/tmp/autorecon",
                                port_scans: str = "top-100-ports", service_scans: str = "default",
                                heartbeat: int = 60, timeout: int = 300,
                                additional_args: str = "") -> Dict[str, Any]:
        """
        Execute AutoRecon for comprehensive automated reconnaissance.

        Args:
            target: The target IP address or hostname
            output_dir: Output directory for results
            port_scans: Port scan configuration
            service_scans: Service scan configuration
            heartbeat: Heartbeat interval in seconds
            timeout: Timeout for individual scans
            additional_args: Additional AutoRecon arguments

        Returns:
            Comprehensive automated reconnaissance results
        """
        data = {
            "target": target,
            "output_dir": output_dir,
            "port_scans": port_scans,
            "service_scans": service_scans,
            "heartbeat": heartbeat,
            "timeout": timeout,
            "additional_args": additional_args
        }
        logger.info(f"🔄 Starting AutoRecon: {target}")
        result = CySword_client.safe_post("api/tools/autorecon", data)
        if result.get("success"):
            logger.info(f"✅ AutoRecon completed for {target}")
        else:
            logger.error(f"❌ AutoRecon failed for {target}")
        return result

    @mcp.tool()
    def fierce_scan(domain: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Fierce for DNS enumeration and reconnaissance.

        Args:
            domain: The target domain
            additional_args: Additional Fierce arguments

        Returns:
            DNS enumeration results
        """
        data = {
            "domain": domain,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Fierce scan: {domain}")
        result = CySword_client.safe_post("api/tools/fierce", data)
        if result.get("success"):
            logger.info(f"✅ Fierce scan completed for {domain}")
        else:
            logger.error(f"❌ Fierce scan failed for {domain}")
        return result

    @mcp.tool()
    def dnsenum_scan(domain: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Dnsenum for comprehensive DNS enumeration.

        Args:
            domain: The target domain
            additional_args: Additional Dnsenum arguments

        Returns:
            Comprehensive DNS enumeration results
        """
        data = {
            "domain": domain,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Dnsenum scan: {domain}")
        result = CySword_client.safe_post("api/tools/dnsenum", data)
        if result.get("success"):
            logger.info(f"✅ Dnsenum scan completed for {domain}")
        else:
            logger.error(f"❌ Dnsenum scan failed for {domain}")
        return result

    @mcp.tool()
    def autorecon_scan(target: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute AutoRecon for automated service enumeration.

        Args:
            target: The target IP or hostname
            additional_args: Additional AutoRecon arguments

        Returns:
            Automated reconnaissance results
        """
        data = {
            "target": target,
            "additional_args": additional_args
        }
        logger.info(f"🔄 Starting AutoRecon scan: {target}")
        result = CySword_client.safe_post("api/tools/autorecon_basic", data)
        if result.get("success"):
            logger.info(f"✅ AutoRecon completed for {target}")
        else:
            logger.error(f"❌ AutoRecon failed for {target}")
        return result

    @mcp.tool()
    def paramspider_discovery(domain: str) -> Dict[str, Any]:
        """Alias for paramspider_mining."""
        return paramspider_mining(domain)
