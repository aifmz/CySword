from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

def register_binary_tools(mcp, CySword_client, CySwordColors):
    """Register binary analysis and reverse engineering tools."""

    @mcp.tool()
    def checksec_analyze(filename: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute checksec for binary security feature analysis with enhanced logging.

        Args:
            filename: The binary file to analyze
            additional_args: Additional checksec arguments

        Returns:
            Binary security feature analysis results
        """
        data = {
            "filename": filename,
            "additional_args": additional_args
        }
        logger.info(f"🛡️ Starting checksec analysis: {filename}")
        result = CySword_client.safe_post("api/tools/checksec", data)
        if result.get("success"):
            logger.info("✅ checksec analysis completed")
        else:
            logger.error("❌ checksec analysis failed")
        return result

    @mcp.tool()
    def gdb_analyze(filename: str, commands: str = "info functions", additional_args: str = "--batch") -> Dict[str, Any]:
        """
        Execute GDB for binary debugging and analysis with enhanced logging.

        Args:
            filename: The binary file to debug
            commands: GDB commands to execute
            additional_args: Additional GDB arguments

        Returns:
            GDB debugging and analysis results
        """
        data = {
            "filename": filename,
            "commands": commands,
            "additional_args": additional_args
        }
        logger.info(f"🐞 Starting GDB analysis: {filename}")
        result = CySword_client.safe_post("api/tools/gdb", data)
        if result.get("success"):
            logger.info("✅ GDB analysis completed")
        else:
            logger.error("❌ GDB analysis failed")
        return result

    @mcp.tool()
    def radare2_analyze(filename: str, commands: str = "aaa;i;f;q", additional_args: str = "-q") -> Dict[str, Any]:
        """
        Execute Radare2 for advanced binary analysis and reverse engineering.

        Args:
            filename: The binary file to analyze
            commands: Radare2 commands to execute
            additional_args: Additional Radare2 arguments

        Returns:
            Advanced binary analysis results
        """
        data = {
            "filename": filename,
            "commands": commands,
            "additional_args": additional_args
        }
        logger.info(f"⚙️ Starting Radare2 analysis: {filename}")
        result = CySword_client.safe_post("api/tools/radare2", data)
        if result.get("success"):
            logger.info("✅ Radare2 analysis completed")
        else:
            logger.error("❌ Radare2 analysis failed")
        return result

    @mcp.tool()
    def binwalk_analyze(filename: str, extract: bool = False, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Binwalk for binary analysis and extraction with enhanced logging.

        Args:
            filename: The file to analyze
            extract: Whether to extract discovered files
            additional_args: Additional Binwalk arguments

        Returns:
            Binary analysis and extraction results
        """
        data = {
            "filename": filename,
            "extract": extract,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Binwalk analysis: {filename}")
        result = CySword_client.safe_post("api/tools/binwalk", data)
        if result.get("success"):
            logger.info("✅ Binwalk analysis completed")
        else:
            logger.error("❌ Binwalk analysis failed")
        return result

    @mcp.tool()
    def strings_extract(filename: str, min_len: int = 4, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute strings for extracting printable characters from files with enhanced logging.

        Args:
            filename: The file to analyze
            min_len: Minimum string length
            additional_args: Additional strings arguments

        Returns:
            Extracted printable strings
        """
        data = {
            "filename": filename,
            "min_len": min_len,
            "additional_args": additional_args
        }
        logger.info(f"📄 Starting strings analysis: {filename}")
        result = CySword_client.safe_post("api/tools/strings", data)
        if result.get("success"):
            logger.info("✅ strings analysis completed")
        else:
            logger.error("❌ strings analysis failed")
        return result

    @mcp.tool()
    def xxd_hexdump(filename: str, length: int = 0, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute xxd for creating a hex dump of a file.

        Args:
            filename: File to dump
            length: Number of bytes to dump
            additional_args: Additional xxd arguments

        Returns:
            Hex dump of the file
        """
        data = {"filename": filename, "length": length, "additional_args": additional_args}
        logger.info(f"🔍 Starting xxd hexdump: {filename}")
        return CySword_client.safe_post("api/tools/xxd", data)

    @mcp.tool()
    def ghidra_analysis(filename: str, script: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Ghidra headless analyzer for automated reverse engineering.

        Args:
            filename: The binary file to analyze
            script: Ghidra script to execute
            additional_args: Additional Ghidra arguments

        Returns:
            Ghidra analysis results
        """
        data = {
            "filename": filename,
            "script": script,
            "additional_args": additional_args
        }
        logger.info(f"🐉 Starting Ghidra analysis: {filename}")
        result = CySword_client.safe_post("api/tools/ghidra", data)
        if result.get("success"):
            logger.info("✅ Ghidra analysis completed")
        else:
            logger.error("❌ Ghidra analysis failed")
        return result

    @mcp.tool()
    def objdump_analyze(filename: str, disassemble: bool = True, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute objdump for binary disassembly and information display.

        Args:
            filename: The binary file to analyze
            disassemble: Disassemble sections
            additional_args: Additional objdump arguments

        Returns:
            Binary disassembly results
        """
        data = {
            "filename": filename,
            "disassemble": disassemble,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting objdump analysis: {filename}")
        result = CySword_client.safe_post("api/tools/objdump", data)
        if result.get("success"):
            logger.info("✅ objdump analysis completed")
        else:
            logger.error("❌ objdump analysis failed")
        return result

    @mcp.tool()
    def strace_analyze(command: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute strace for system call tracing and analysis.

        Args:
            command: The command to trace
            additional_args: Additional strace arguments

        Returns:
            System call tracing results
        """
        data = {
            "command": command,
            "additional_args": additional_args
        }
        logger.info(f"📊 Starting strace on: {command}")
        result = CySword_client.safe_post("api/tools/strace", data)
        if result.get("success"):
            logger.info("✅ strace completed")
        else:
            logger.error("❌ strace failed")
        return result

    @mcp.tool()
    def ropgadget_search(filename: str, additional_args: str = "--ropchain") -> Dict[str, Any]:
        """
        Execute ROPGadget for finding ROP gadgets in binaries.

        Args:
            filename: The binary file to analyze
            additional_args: Additional ROPGadget arguments

        Returns:
            Discovered ROP gadgets
        """
        data = {"binary": filename, "additional_args": additional_args}
        logger.info(f"⚙️ Starting ROPGadget search: {filename}")
        return CySword_client.safe_post("api/tools/ropgadget", data)

    @mcp.tool()
    def pwntools_exploit(script_content: str) -> Dict[str, Any]:
        """Run a pwntools-based exploit script."""
        data = {"script": script_content}
        return CySword_client.safe_post("api/tools/pwntools", data)

    @mcp.tool()
    def one_gadget_search(filename: str) -> Dict[str, Any]:
        """Search for one-gadget RCE in a binary."""
        data = {"filename": filename}
        return CySword_client.safe_post("api/tools/one-gadget", data)

    @mcp.tool()
    def libc_database_lookup(symbol: str, offset: str) -> Dict[str, Any]:
        """Lookup libc version based on symbol offset."""
        data = {"symbol": symbol, "offset": offset}
        return CySword_client.safe_post("api/tools/libc-database", data)

    @mcp.tool()
    def gdb_peda_debug(filename: str, commands: str = "") -> Dict[str, Any]:
        """Run GDB with PEDA extension."""
        data = {"filename": filename, "commands": commands}
        return CySword_client.safe_post("api/tools/gdb-peda", data)

    @mcp.tool()
    def angr_symbolic_execution(filename: str, script: str = "") -> Dict[str, Any]:
        """Run angr for symbolic execution analysis."""
        data = {"filename": filename, "script": script}
        return CySword_client.safe_post("api/tools/angr", data)

    @mcp.tool()
    def ropper_gadget_search(filename: str) -> Dict[str, Any]:
        """Execute Ropper for finding gadgets in binaries."""
        data = {"filename": filename}
        return CySword_client.safe_post("api/tools/ropper", data)

    @mcp.tool()
    def pwninit_setup(filename: str) -> Dict[str, Any]:
        """Setup pwn environment for a binary using pwninit."""
        data = {"filename": filename}
        return CySword_client.safe_post("api/tools/pwninit", data)
