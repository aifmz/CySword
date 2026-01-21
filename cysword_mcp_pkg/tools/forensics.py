from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

def register_forensics_tools(mcp, CySword_client, CySwordColors):
    """Register digital forensics and incident response tools."""

    @mcp.tool()
    def volatility_analyze(profile: str, filename: str, command: str = "pslist", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Volatility for memory forensics with enhanced logging.

        Args:
            profile: Volatility profile to use
            filename: Memory dump filename
            command: Volatility command (pslist, memdump, connscan, etc.)
            additional_args: Additional Volatility arguments

        Returns:
            Memory forensics analysis results
        """
        data = {
            "profile": profile,
            "filename": filename,
            "command": command,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Volatility analysis: {command} on {filename}")
        result = CySword_client.safe_post("api/tools/volatility", data)
        if result.get("success"):
            logger.info("✅ Volatility analysis completed")
        else:
            logger.error("❌ Volatility analysis failed")
        return result

    @mcp.tool()
    def foremost_carving(filename: str, output_dir: str = "/tmp/foremost_output", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Foremost for file carving and data recovery with enhanced logging.

        Args:
            filename: The image or file to carve
            output_dir: Directory to save carved files
            additional_args: Additional Foremost arguments

        Returns:
            File carving and recovery results
        """
        data = {
            "filename": filename,
            "output_dir": output_dir,
            "additional_args": additional_args
        }
        logger.info(f"📁 Starting Foremost file carving: {filename}")
        result = CySword_client.safe_post("api/tools/foremost", data)
        if result.get("success"):
            logger.info(f"✅ Foremost completed: {output_dir}")
        else:
            logger.error("❌ Foremost failed")
        return result

    @mcp.tool()
    def steghide_analysis(filename: str, passphrase: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Steghide to extract hidden data from files with enhanced logging.

        Args:
            filename: The file with hidden data
            passphrase: Passphrase for extraction
            additional_args: Additional Steghide arguments

        Returns:
            Steganography extraction results
        """
        data = {
            "filename": filename,
            "passphrase": passphrase,
            "additional_args": additional_args
        }
        logger.info(f"🖼️ Starting Steghide extraction: {filename}")
        result = CySword_client.safe_post("api/tools/steghide", data)
        if result.get("success"):
            logger.info("✅ Steghide extraction completed")
        else:
            logger.error("❌ Steghide extraction failed")
        return result

    @mcp.tool()
    def exiftool_extract(filename: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Exiftool for metadata analysis with enhanced logging.

        Args:
            filename: The file to analyze
            additional_args: Additional Exiftool arguments

        Returns:
            Metadata analysis results
        """
        data = {
            "filename": filename,
            "additional_args": additional_args
        }
        logger.info(f"📷 Starting Exiftool analysis: {filename}")
        result = CySword_client.safe_post("api/tools/exiftool", data)
        if result.get("success"):
            logger.info("✅ Exiftool analysis completed")
        else:
            logger.error("❌ Exiftool analysis failed")
        return result

    @mcp.tool()
    def chkrootkit_scan(additional_args: str = "") -> Dict[str, Any]:
        """
        Execute chkrootkit for rootkit detection with enhanced logging.

        Args:
            additional_args: Additional chkrootkit arguments

        Returns:
            Rootkit detection results
        """
        data = {
            "additional_args": additional_args
        }
        logger.info("🛡️ Starting chkrootkit scan")
        result = CySword_client.safe_post("api/tools/chkrootkit", data)
        if result.get("success"):
            logger.info("✅ chkrootkit scan completed")
        else:
            logger.error("❌ chkrootkit scan failed")
        return result

    @mcp.tool()
    def rkhunter_scan(additional_args: str = "--check") -> Dict[str, Any]:
        """
        Execute rkhunter for advanced rootkit and vulnerability scanning.

        Args:
            additional_args: Additional rkhunter arguments

        Returns:
            Advanced rootkit detection results
        """
        data = {
            "additional_args": additional_args
        }
        logger.info("🛡️ Starting rkhunter scan")
        result = CySword_client.safe_post("api/tools/rkhunter", data)
        if result.get("success"):
            logger.info("✅ rkhunter scan completed")
        else:
            logger.error("❌ rkhunter scan failed")
        return result

    @mcp.tool()
    def volatility3_analyze(filename: str, command: str = "windows.pslist", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Volatility3 for modern memory forensics.

        Args:
            filename: Memory dump filename
            command: Volatility3 plugin to run
            additional_args: Additional Volatility3 arguments

        Returns:
            Advanced memory forensics results
        """
        data = {"filename": filename, "command": command, "additional_args": additional_args}
        logger.info(f"🔍 Starting Volatility3 analysis: {command}")
        return CySword_client.safe_post("api/tools/volatility3", data)

    @mcp.tool()
    def hashpump_attack(hexhash: str, data: str, add: str, key_len: int) -> Dict[str, Any]:
        """Execute HashPump for hash length extension attacks."""
        data_payload = {"hash": hexhash, "data": data, "add": add, "key_len": key_len}
        return CySword_client.safe_post("api/tools/hashpump", data_payload)
