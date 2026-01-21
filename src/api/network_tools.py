#!/usr/bin/env python3
"""
CySword - Network Discovery & Enumeration API Endpoints
Endpoints for: Rustscan, Masscan, SMBmap, Responder, Nbtscan, Arp-scan, 
Enum4linux, Enum4linux-ng, NetExec, Rpcclient.
"""

import logging
from flask import Blueprint, request, jsonify
from src.api.common import execute_command_with_recovery

network_api = Blueprint('network_api', __name__)
logger = logging.getLogger(__name__)


@network_api.route("/api/tools/rustscan", methods=["POST"])
def rustscan():
    """Execute rustscan for fast port discovery"""
    try:
        params = request.json
        target = params.get("target", "")
        batch_size = params.get("batch_size", 4500)
        ports = params.get("ports", "")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"rustscan -a {target} -b {batch_size}"
        if ports:
            command += f" -p {ports}"
        if additional_args:
            command += f" -- {additional_args}"

        logger.info(f"🌐 Starting Rustscan: {target}")
        result = execute_command_with_recovery("rustscan", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in rustscan endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@network_api.route("/api/tools/masscan", methods=["POST"])
def masscan():
    """Execute masscan for massive port scanning"""
    try:
        params = request.json
        target = params.get("target", "")
        ports = params.get("ports", "0-65535")
        rate = params.get("rate", 1000)
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"masscan {target} -p{ports} --rate {rate}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🌐 Starting Masscan: {target}")
        result = execute_command_with_recovery("masscan", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in masscan endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@network_api.route("/api/tools/smbmap", methods=["POST"])
def smbmap():
    """Execute smbmap for SMB share enumeration"""
    try:
        params = request.json
        target = params.get("target", "")
        username = params.get("username", "")
        password = params.get("password", "")
        domain = params.get("domain", ".")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"smbmap -H {target}"
        if username: command += f" -u {username}"
        if password: command += f" -p {password}"
        if domain: command += f" -d {domain}"
        if additional_args: command += f" {additional_args}"

        logger.info(f"📁 Starting SMBmap: {target}")
        result = execute_command_with_recovery("smbmap", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in smbmap endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@network_api.route("/api/tools/responder", methods=["POST"])
def responder():
    """Execute responder for LLMNR/NBT-NS poisoning simulation"""
    try:
        params = request.json
        interface = params.get("interface", "eth0")
        additional_args = params.get("additional_args", "-pv")

        command = f"responder -I {interface} {additional_args}"

        logger.info(f"📻 Starting Responder on {interface}")
        result = execute_command_with_recovery("responder", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in responder endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@network_api.route("/api/tools/nbtscan", methods=["POST"])
def nbtscan():
    """Execute nbtscan for NetBIOS name server scanning"""
    try:
        params = request.json
        target = params.get("target", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"nbtscan {target}"

        logger.info(f"🔍 Starting Nbtscan: {target}")
        result = execute_command_with_recovery("nbtscan", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in nbtscan endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@network_api.route("/api/tools/arp-scan", methods=["POST"])
def arp_scan():
    """Execute arp-scan for local network discovery"""
    try:
        params = request.json
        interface = params.get("interface", "eth0")
        target = params.get("target", "--localnet")

        command = f"arp-scan -I {interface} {target}"

        logger.info(f"🔍 Starting Arp-scan on {interface}")
        result = execute_command_with_recovery("arp-scan", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in arp-scan endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@network_api.route("/api/tools/enum4linux", methods=["POST"])
def enum4linux():
    """Execute enum4linux for Windows/Samba enumeration"""
    try:
        params = request.json
        target = params.get("target", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"enum4linux -a {target}"

        logger.info(f"📁 Starting Enum4linux: {target}")
        result = execute_command_with_recovery("enum4linux", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in enum4linux endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@network_api.route("/api/tools/enum4linux-ng", methods=["POST"])
def enum4linux_ng():
    """Execute enum4linux-ng for next-gen Windows/Samba enumeration"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "-A")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"enum4linux-ng {additional_args} {target}"

        logger.info(f"📁 Starting Enum4linux-ng: {target}")
        result = execute_command_with_recovery("enum4linux-ng", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in enum4linux-ng endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@network_api.route("/api/tools/netexec", methods=["POST"])
def netexec():
    """Execute NetExec (formerly CrackMapExec) for network exploitation testing"""
    try:
        params = request.json
        target = params.get("target", "")
        protocol = params.get("protocol", "smb")
        username = params.get("username", "")
        password = params.get("password", "")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"nxc {protocol} {target}"
        if username: command += f" -u {username}"
        if password: command += f" -p {password}"
        if additional_args: command += f" {additional_args}"

        logger.info(f"🔍 Starting NetExec {protocol} scan: {target}")
        result = execute_command_with_recovery("netexec", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in netexec endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@network_api.route("/api/tools/rpcclient", methods=["POST"])
def rpcclient():
    """Execute rpcclient for MS-RPC enumeration"""
    try:
        params = request.json
        target = params.get("target", "")
        command = params.get("command", "enumdomusers")
        username = params.get("username", "")
        password = params.get("password", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        cmd = f"rpcclient -U \"{username}%{password}\" -c \"{command}\" {target}" if username else f"rpcclient -N -c \"{command}\" {target}"

        logger.info(f"📁 Starting Rpcclient: {target} (Cmd: {command})")
        result = execute_command_with_recovery("rpcclient", cmd, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in rpcclient endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500
