#!/usr/bin/env python3
"""
CySword - Binary Analysis & Reverse Engineering API Endpoints
Endpoints for: GDB, Radare2, Binwalk, Ropgadget, Checksec.
"""

import logging
from flask import Blueprint, request, jsonify
from src.api.common import execute_command_with_recovery

binary_api = Blueprint('binary_api', __name__)
logger = logging.getLogger(__name__)


@binary_api.route("/api/tools/gdb", methods=["POST"])
def gdb():
    """Execute GDB for binary analysis and debugging"""
    try:
        params = request.json
        binary = params.get("binary") or params.get("filename", "")
        commands = params.get("commands", "")
        script_file = params.get("script_file", "")
        additional_args = params.get("additional_args", "")

        if not binary:
            return jsonify({"error": "Binary parameter is required"}), 400

        command = f"gdb -q"
        if script_file:
            command += f" -x {script_file}"
        if commands:
            command += f" -ex \"{commands}\""
        command += f" {binary} {additional_args} --batch"

        logger.info(f"🔧 Starting GDB analysis: {binary}")
        result = execute_command_with_recovery("gdb", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in gdb endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/radare2", methods=["POST"])
def radare2():
    """Execute radare2 for binary analysis and reverse engineering"""
    try:
        params = request.json
        binary = params.get("binary") or params.get("filename", "")
        commands = params.get("commands", "aaa;ifl")
        additional_args = params.get("additional_args", "")

        if not binary:
            return jsonify({"error": "Binary parameter is required"}), 400

        command = f"r2 -q -c \"{commands}\" {binary} {additional_args}"

        logger.info(f"🔧 Starting Radare2 analysis: {binary}")
        result = execute_command_with_recovery("radare2", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in radare2 endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/binwalk", methods=["POST"])
def binwalk():
    """Execute binwalk for firmware analysis and file carving"""
    try:
        params = request.json
        file = params.get("file") or params.get("filename", "")
        extract = params.get("extract", True)
        additional_args = params.get("additional_args", "")

        if not file:
            return jsonify({"error": "File parameter is required"}), 400

        command = f"binwalk"
        if extract:
            command += " -e"
        command += f" {file} {additional_args}"

        logger.info(f"🔧 Starting Binwalk analysis: {file}")
        result = execute_command_with_recovery("binwalk", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in binwalk endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/ropgadget", methods=["POST"])
def ropgadget():
    """Execute ROPGadget for finding ROP gadgets in binaries"""
    try:
        params = request.json
        binary = params.get("binary") or params.get("filename", "")
        additional_args = params.get("additional_args", "--ropchain")

        if not binary:
            return jsonify({"error": "Binary parameter is required"}), 400

        command = f"ROPGadget --binary {binary} {additional_args}"

        logger.info(f"🔧 Starting ROPGadget analysis: {binary}")
        result = execute_command_with_recovery("ropgadget", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in ropgadget endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/checksec", methods=["POST"])
def checksec():
    """Execute checksec for binary security feature analysis"""
    try:
        params = request.json
        file = params.get("file") or params.get("filename", "")

        if not file:
            return jsonify({"error": "File parameter is required"}), 400

        command = f"checksec --file={file}"

        logger.info(f"🔧 Starting Checksec analysis: {file}")
        result = execute_command_with_recovery("checksec", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in checksec endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/strings", methods=["POST"])
def strings():
    """Execute strings for extracting printable characters"""
    try:
        params = request.json
        filename = params.get("filename", "")
        min_len = params.get("min_len", 4)
        additional_args = params.get("additional_args", "")

        if not filename:
            return jsonify({"error": "Filename is required"}), 400

        command = f"strings -n {min_len} {additional_args} {filename}"
        result = execute_command_with_recovery("strings", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/xxd", methods=["POST"])
def xxd():
    """Execute xxd for hex dumps"""
    try:
        params = request.json
        filename = params.get("filename", "")
        length = params.get("length", 0)
        additional_args = params.get("additional_args", "")

        if not filename:
            return jsonify({"error": "Filename is required"}), 400

        command = f"xxd"
        if length > 0:
            command += f" -l {length}"
        command += f" {additional_args} {filename}"
        
        result = execute_command_with_recovery("xxd", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/ghidra", methods=["POST"])
def ghidra():
    """Execute Ghidra headless analyzer"""
    try:
        params = request.json
        filename = params.get("filename", "")
        script = params.get("script", "")
        additional_args = params.get("additional_args", "")

        if not filename:
            return jsonify({"error": "Filename is required"}), 400

        # Note: Ghidra headless needs complex params, this is a simplified version
        command = f"analyzeHeadless /tmp ghidra_project -import {filename} {additional_args}"
        if script:
            command += f" -postScript {script}"
        
        result = execute_command_with_recovery("ghidra", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/objdump", methods=["POST"])
def objdump():
    """Execute objdump for binary disassembly"""
    try:
        params = request.json
        filename = params.get("filename", "")
        additional_args = params.get("additional_args", "-d -M intel")

        if not filename:
            return jsonify({"error": "Filename is required"}), 400

        command = f"objdump {additional_args} {filename}"
        result = execute_command_with_recovery("objdump", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/strace", methods=["POST"])
def strace_tool():
    """Execute strace for system call tracing"""
    try:
        params = request.json
        command_to_trace = params.get("command", "")
        additional_args = params.get("additional_args", "")

        if not command_to_trace:
            return jsonify({"error": "Command is required"}), 400

        command = f"strace {additional_args} {command_to_trace}"
        result = execute_command_with_recovery("strace", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/ltrace", methods=["POST"])
def ltrace_tool():
    """Execute ltrace for library call tracing"""
    try:
        params = request.json
        command_to_trace = params.get("command", "")
        additional_args = params.get("additional_args", "")

        if not command_to_trace:
            return jsonify({"error": "Command is required"}), 400

        command = f"ltrace {additional_args} {command_to_trace}"
        result = execute_command_with_recovery("ltrace", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/pwntools", methods=["POST"])
def pwntools():
    """Run a pwntools script"""
    try:
        params = request.json
        script = params.get("script", "")
        
        if not script:
            return jsonify({"error": "Script content is required"}), 400

        # Save to temp file and run
        import tempfile
        import os
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False, mode='w') as f:
            f.write(script)
            temp_path = f.name
        
        command = f"python3 {temp_path}"
        result = execute_command(command)
        os.unlink(temp_path)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/one-gadget", methods=["POST"])
def one_gadget():
    """Execute one_gadget search"""
    try:
        params = request.json
        filename = params.get("filename", "")
        if not filename:
            return jsonify({"error": "Filename is required"}), 400
        
        command = f"one_gadget {filename}"
        result = execute_command_with_recovery("one_gadget", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/libc-database", methods=["POST"])
def libc_database():
    """Lookup libc version"""
    try:
        params = request.json
        symbol = params.get("symbol", "")
        offset = params.get("offset", "")
        if not symbol or not offset:
            return jsonify({"error": "Symbol and offset are required"}), 400
        
        command = f"find {symbol} {offset}" # Assuming libc-database find script
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/gdb-peda", methods=["POST"])
def gdb_peda():
    """Run GDB with PEDA"""
    try:
        params = request.json
        filename = params.get("filename", "")
        commands = params.get("commands", "")
        if not filename:
            return jsonify({"error": "Filename is required"}), 400
        
        # PEDA is usually loaded via .gdbinit, so we just run gdb
        command = f"gdb -q -ex \"set confirm off\""
        if commands:
            command += f" -ex \"{commands}\""
        command += f" {filename} --batch"
        
        result = execute_command_with_recovery("gdb", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/angr", methods=["POST"])
def angr():
    """Run angr script"""
    try:
        params = request.json
        filename = params.get("filename", "")
        script = params.get("script", "")
        
        command = f"python3 -c \"import angr; b = angr.Project('{filename}'); print(b)\""
        if script:
            # Similar to pwntools
            import tempfile
            import os
            with tempfile.NamedTemporaryFile(suffix='.py', delete=False, mode='w') as f:
                f.write(script)
                temp_path = f.name
            command = f"python3 {temp_path}"
            result = execute_command(command)
            os.unlink(temp_path)
            return jsonify(result)
        
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/ropper", methods=["POST"])
def ropper():
    """Execute Ropper"""
    try:
        params = request.json
        filename = params.get("filename", "")
        if not filename:
            return jsonify({"error": "Filename is required"}), 400
        
        command = f"ropper --file {filename} --nocolor"
        result = execute_command_with_recovery("ropper", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@binary_api.route("/api/tools/pwninit", methods=["POST"])
def pwninit():
    """Execute pwninit"""
    try:
        params = request.json
        filename = params.get("filename", "")
        if not filename:
            return jsonify({"error": "Filename is required"}), 400
        
        command = f"pwninit --bin {filename} --no-template"
        result = execute_command_with_recovery("pwninit", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
