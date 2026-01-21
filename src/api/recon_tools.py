#!/usr/bin/env python3
"""
CySword - Reconnaissance API Endpoints
Endpoints for: Amass, Subfinder, Katana, Gau, Waybackurls, Httpx, Wafw00f, 
Fierce, Dnsenum, Feroxbuster, Dirsearch, Arjun, Paramspider, Ffuf.
"""

import logging
from flask import Blueprint, request, jsonify
from src.api.common import execute_command_with_recovery

recon_api = Blueprint('recon_api', __name__)
logger = logging.getLogger(__name__)


@recon_api.route("/api/tools/amass", methods=["POST"])
def amass():
    """Execute amass for subdomain enumeration"""
    try:
        params = request.json
        target = params.get("target", "")
        mode = params.get("mode", "enum")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"amass {mode} -d {target}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting Amass {mode}: {target}")
        result = execute_command_with_recovery("amass", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in amass endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/subfinder", methods=["POST"])
def subfinder():
    """Execute subfinder for fast subdomain discovery"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"subfinder -d {target}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting Subfinder: {target}")
        result = execute_command_with_recovery("subfinder", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in subfinder endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/katana", methods=["POST"])
def katana():
    """Execute katana for high-performance crawling"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"katana -u {target}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🕷️ Starting Katana spider: {target}")
        result = execute_command_with_recovery("katana", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in katana endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/gau", methods=["POST"])
def gau():
    """Execute gau for fetching known URLs"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"gau {target}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔗 Starting Gau: {target}")
        result = execute_command_with_recovery("gau", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in gau endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/waybackurls", methods=["POST"])
def waybackurls():
    """Execute waybackurls for fetching archived URLs"""
    try:
        params = request.json
        target = params.get("target", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"echo {target} | waybackurls"

        logger.info(f"🕒 Starting Waybackurls: {target}")
        result = execute_command_with_recovery("waybackurls", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in waybackurls endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/httpx", methods=["POST"])
def httpx():
    """Execute httpx for HTTP probing and technology detection"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "-tech-detect -status-code")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"echo {target} | httpx {additional_args}"

        logger.info(f"🌐 Starting Httpx: {target}")
        result = execute_command_with_recovery("httpx", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in httpx endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/wafw00f", methods=["POST"])
def wafw00f():
    """Execute wafw00f for WAF detection"""
    try:
        params = request.json
        target = params.get("target", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"wafw00f {target}"

        logger.info(f"🛡️ Starting Wafw00f: {target}")
        result = execute_command_with_recovery("wafw00f", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in wafw00f endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/fierce", methods=["POST"])
def fierce():
    """Execute fierce for DNS reconnaissance"""
    try:
        params = request.json
        target = params.get("target", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"fierce --domain {target}"

        logger.info(f"📡 Starting Fierce DNS scan: {target}")
        result = execute_command_with_recovery("fierce", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in fierce endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/dnsenum", methods=["POST"])
def dnsenum():
    """Execute dnsenum for DNS enumeration"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "--enum")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"dnsenum {additional_args} {target}"

        logger.info(f"📡 Starting Dnsenum: {target}")
        result = execute_command_with_recovery("dnsenum", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in dnsenum endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/feroxbuster", methods=["POST"])
def feroxbuster():
    """Execute feroxbuster for fast directory discovery"""
    try:
        params = request.json
        target = params.get("target", "")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"feroxbuster -u {target} -w {wordlist}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"📁 Starting Feroxbuster: {target}")
        result = execute_command_with_recovery("feroxbuster", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in feroxbuster endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/dirsearch", methods=["POST"])
def dirsearch():
    """Execute dirsearch for web path discovery"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"dirsearch -u {target}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"📁 Starting Dirsearch: {target}")
        result = execute_command_with_recovery("dirsearch", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in dirsearch endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/arjun", methods=["POST"])
def arjun():
    """Execute arjun for HTTP parameter discovery"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"arjun -u {target}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting Arjun: {target}")
        result = execute_command_with_recovery("arjun", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in arjun endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/paramspider", methods=["POST"])
def paramspider():
    """Execute paramspider for mining URLs from archives"""
    try:
        params = request.json
        target = params.get("target", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"paramspider -d {target}"

        logger.info(f"🕸️ Starting ParamSpider: {target}")
        result = execute_command_with_recovery("paramspider", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in paramspider endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@recon_api.route("/api/tools/ffuf", methods=["POST"])
def ffuf():
    """Execute ffuf for ultra-fast web fuzzing"""
    try:
        params = request.json
        target = params.get("target", "")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400
        
        # Ensure target has FUZZ if not provided
        if "FUZZ" not in target:
            target = target.rstrip("/") + "/FUZZ"

        command = f"ffuf -u {target} -w {wordlist}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"⚡ Starting Ffuf: {target}")
        result = execute_command_with_recovery("ffuf", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in ffuf endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500
