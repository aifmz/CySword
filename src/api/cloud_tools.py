#!/usr/bin/env python3
"""
CySword - Cloud & Container Security Tools API Endpoints
Endpoints for: Prowler, Trivy, Scout-Suite, Cloudmapper, Pacu, Kube-hunter, Kube-bench, 
Docker-bench-security, Clair, Falco, Checkov, Terrascan.
"""

import logging
from flask import Blueprint, request, jsonify
from src.api.common import execute_command_with_recovery

cloud_api = Blueprint('cloud_api', __name__)
logger = logging.getLogger(__name__)


@cloud_api.route("/api/tools/prowler", methods=["POST"])
def prowler():
    """Execute prowler for AWS/Azure security assessment"""
    try:
        params = request.json
        provider = params.get("provider", "aws")
        regions = params.get("regions", "")
        additional_args = params.get("additional_args", "")

        command = f"prowler {provider}"
        if regions:
            command += f" -f {regions}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☁️ Starting Prowler assessment for {provider}")
        result = execute_command_with_recovery("prowler", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in prowler endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/trivy", methods=["POST"])
def trivy():
    """Execute trivy for container image/filesystem scanning"""
    try:
        params = request.json
        target = params.get("target", "")
        mode = params.get("mode", "image")
        severity = params.get("severity", "HIGH,CRITICAL")
        additional_args = params.get("additional_args", "")

        if not target:
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"trivy {mode} --severity {severity} {target}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🐳 Starting Trivy {mode} scan: {target}")
        result = execute_command_with_recovery("trivy", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in trivy endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/scout-suite", methods=["POST"])
def scout_suite():
    """Execute scout-suite for multi-cloud security assessment"""
    try:
        params = request.json
        provider = params.get("provider", "aws")
        profile = params.get("profile", "")
        additional_args = params.get("additional_args", "")

        command = f"scout {provider}"
        if profile:
            command += f" --profile {profile}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☁️ Starting Scout Suite assessment for {provider}")
        result = execute_command_with_recovery("scout-suite", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in scout-suite endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/cloudmapper", methods=["POST"])
def cloudmapper():
    """Execute cloudmapper for AWS environment mapping"""
    try:
        params = request.json
        account = params.get("account", "")
        command_type = params.get("command", "collect")
        additional_args = params.get("additional_args", "")

        command = f"python3 cloudmapper.py {command_type}"
        if account:
            command += f" --account {account}"
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☁️ Starting CloudMapper {command_type}")
        result = execute_command_with_recovery("cloudmapper", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in cloudmapper endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/pacu", methods=["POST"])
def pacu():
    """Execute pacu for AWS exploitation testing"""
    try:
        params = request.json
        cmd = params.get("exec", "")

        command = f"pacu --exec \"{cmd}\"" if cmd else "pacu"

        logger.info(f"☁️ Executing Pacu command")
        result = execute_command_with_recovery("pacu", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in pacu endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/kube-hunter", methods=["POST"])
def kube_hunter():
    """Execute kube-hunter for Kubernetes security testing"""
    try:
        params = request.json
        remote = params.get("remote", "")
        cidr = params.get("cidr", "")
        additional_args = params.get("additional_args", "")

        command = "kube-hunter"
        if remote: command += f" --remote {remote}"
        elif cidr: command += f" --cidr {cidr}"
        
        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☸️ Starting Kube-hunter scan")
        result = execute_command_with_recovery("kube-hunter", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in kube-hunter endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/kube-bench", methods=["POST"])
def kube_bench():
    """Execute kube-bench for Kubernetes CIS benchmark testing"""
    try:
        params = request.json
        benchmark = params.get("benchmark", "")
        additional_args = params.get("additional_args", "")

        command = "kube-bench"
        if benchmark: command += f" {benchmark}"
        if additional_args: command += f" {additional_args}"

        logger.info(f"☸️ Starting Kube-bench assessment")
        result = execute_command_with_recovery("kube-bench", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in kube-bench endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/docker-bench-security", methods=["POST"])
def docker_bench():
    """Execute docker-bench-security for Docker environment testing"""
    try:
        params = request.json
        additional_args = params.get("additional_args", "")

        command = f"docker-bench-security {additional_args}"

        logger.info(f"🐳 Starting Docker Bench Security assessment")
        result = execute_command_with_recovery("docker-bench", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in docker-bench endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/clair", methods=["POST"])
def clair():
    """Execute clair for container vulnerability analysis"""
    try:
        params = request.json
        target_image = params.get("image", "")

        if not target_image:
            return jsonify({"error": "Image parameter is required"}), 400

        command = f"clair-scanner {target_image}"

        logger.info(f"🐳 Starting Clair scan: {target_image}")
        result = execute_command_with_recovery("clair", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in clair endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/falco", methods=["POST"])
def falco():
    """Execute falco for runtime security monitoring simulation"""
    try:
        params = request.json
        duration = params.get("duration", 60)

        command = f"falco -c /etc/falco/falco.yaml -t {duration}"

        logger.info(f"🦅 Starting Falco runtime monitoring for {duration}s")
        result = execute_command_with_recovery("falco", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in falco endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/checkov", methods=["POST"])
def checkov():
    """Execute checkov for Infrastructure as Code (IaC) scanning"""
    try:
        params = request.json
        directory = params.get("directory", ".")
        framework = params.get("framework", "")
        additional_args = params.get("additional_args", "")

        command = f"checkov -d {directory}"
        if framework: command += f" --framework {framework}"
        if additional_args: command += f" {additional_args}"

        logger.info(f"🏗️  Starting Checkov IaC scan: {directory}")
        result = execute_command_with_recovery("checkov", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in checkov endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500


@cloud_api.route("/api/tools/terrascan", methods=["POST"])
def terrascan():
    """Execute terrascan for Infrastructure as Code (IaC) scanning"""
    try:
        params = request.json
        path = params.get("path", ".")
        iac_type = params.get("iac_type", "terraform")
        additional_args = params.get("additional_args", "")

        command = f"terrascan scan -p {path} -t {iac_type}"
        if additional_args: command += f" {additional_args}"

        logger.info(f"🏗️  Starting Terrascan IaC scan: {path}")
        result = execute_command_with_recovery("terrascan", command, params)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in terrascan endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500
