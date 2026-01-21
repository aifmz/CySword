#!/usr/bin/env python3
"""
CySword - Forensics Tools API Endpoints
Endpoints for: Volatility, Volatility3, Foremost, Steghide, Exiftool, Hashpump.
"""

import logging
from flask import Blueprint, request, jsonify
from src.api.common import execute_command_with_recovery

forensics_api = Blueprint('forensics_api', __name__)
logger = logging.getLogger(__name__)


@forensics_api.route("/api/tools/volatility", methods=["POST"])
def volatility():
    """Execute Volatility 2 for memory forensics"""
    try:
        params = request.json
        file = params.get("file") or params.get("filename", "")
        profile = params.get("profile", "")
        plugin = params.get("plugin", "")
        additional_args = params.get("additional_args", "")

        if not file or not plugin:
            return jsonify({"error": "File and plugin parameters are required"}), 400

        command = f"volatility -f {file}"
        if profile: command += f" --profile={profile}"
        command += f" {plugin} {additional_args}"

        logger.info(f"🔍 Starting Volatility 2: {plugin} on {file}")
        result = execute_command_with_recovery("volatility", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in volatility endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@forensics_api.route("/api/tools/volatility3", methods=["POST"])
def volatility3():
    """Execute Volatility 3 for memory forensics"""
    try:
        params = request.json
        file = params.get("file") or params.get("filename", "")
        plugin = params.get("plugin") or params.get("command", "windows.pslist.PsList")
        additional_args = params.get("additional_args", "")

        if not file:
            return jsonify({"error": "File parameter is required"}), 400

        command = f"vol -f {file} {plugin} {additional_args}"

        logger.info(f"🔍 Starting Volatility 3: {plugin} on {file}")
        result = execute_command_with_recovery("volatility3", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in volatility3 endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@forensics_api.route("/api/tools/foremost", methods=["POST"])
def foremost():
    """Execute foremost for file carving"""
    try:
        params = request.json
        file = params.get("file") or params.get("filename", "")
        output_dir = params.get("output_dir", "")
        additional_args = params.get("additional_args", "")

        if not file:
            return jsonify({"error": "File parameter is required"}), 400

        command = f"foremost -i {file}"
        if output_dir: command += f" -o {output_dir}"
        if additional_args: command += f" {additional_args}"

        logger.info(f"🔍 Starting Foremost: {file}")
        result = execute_command_with_recovery("foremost", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in foremost endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@forensics_api.route("/api/tools/steghide", methods=["POST"])
def steghide():
    """Execute steghide for steganography analysis"""
    try:
        params = request.json
        file = params.get("file") or params.get("filename", "")
        password = params.get("password", "") or params.get("passphrase", "")
        action = params.get("action", "extract")  # extract, info
        additional_args = params.get("additional_args", "")

        if not file:
            return jsonify({"error": "File parameter is required"}), 400

        if action == "extract":
            command = f"steghide extract -sf {file} -p \"{password}\""
        elif action == "info":
            command = f"steghide info {file} -p \"{password}\""
        else:
            return jsonify({"error": f"Invalid action: {action}"}), 400

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting Steghide {action}: {file}")
        result = execute_command_with_recovery("steghide", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in steghide endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@forensics_api.route("/api/tools/exiftool", methods=["POST"])
def exiftool():
    """Execute exiftool for metadata analysis"""
    try:
        params = request.json
        file = params.get("file") or params.get("filename", "")
        additional_args = params.get("additional_args", "")

        if not file:
            return jsonify({"error": "File parameter is required"}), 400

        command = f"exiftool {file} {additional_args}"

        logger.info(f"🔍 Starting Exiftool: {file}")
        result = execute_command_with_recovery("exiftool", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in exiftool endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@forensics_api.route("/api/tools/hashpump", methods=["POST"])
def hashpump():
    """Execute hashpump for hash length extension attacks"""
    try:
        params = request.json
        signature = params.get("signature") or params.get("hash", "")
        data = params.get("data", "")
        key_length = params.get("key_length") or params.get("key_len", "")
        addition = params.get("addition") or params.get("add", "")

        if not all([signature, data, key_length, addition]):
            return jsonify({"error": "Signature, data, key_length, and addition are required"}), 400

        command = f"hashpump -s {signature} -d {data} -k {key_length} -a {addition}"

        logger.info(f"⚓ Starting HashPump attack")
        result = execute_command_with_recovery("hashpump", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in hashpump endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@forensics_api.route("/api/tools/chkrootkit", methods=["POST"])
def chkrootkit():
    """Execute chkrootkit"""
    try:
        params = request.json
        command = "chkrootkit"
        result = execute_command_with_recovery("chkrootkit", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@forensics_api.route("/api/tools/rkhunter", methods=["POST"])
def rkhunter():
    """Execute rkhunter"""
    try:
        params = request.json
        command = "rkhunter --check --sk"
        result = execute_command_with_recovery("rkhunter", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@forensics_api.route("/api/tools/lynis", methods=["POST"])
def lynis():
    """Execute Lynis"""
    try:
        params = request.json
        target = params.get("target", "local")
        additional_args = params.get("additional_args", "audit system")
        
        command = f"lynis {additional_args}"
        result = execute_command_with_recovery("lynis", command, params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
