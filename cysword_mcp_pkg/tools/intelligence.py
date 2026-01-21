from typing import Dict, Any, Optional
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

def register_intelligence_tools(mcp, CySword_client, CySwordColors):
    """Register AI-driven intelligence and target analysis tools."""

    @mcp.tool()
    def vulnerability_intelligence(cve_id: str = "", software: str = "", version: str = "") -> Dict[str, Any]:
        """
        Get intelligence about specific vulnerabilities or software versions.

        Args:
            cve_id: CVE ID to research
            software: Name of software
            version: Software version

        Returns:
            Vulnerability intelligence results including severity and descriptions
        """
        params = {}
        if cve_id: params["cve_id"] = cve_id
        if software: params["software"] = software
        if version: params["version"] = version

        logger.info(f"🧠 Retrieving vulnerability intelligence: {cve_id or software}")
        return CySword_client.safe_get("api/intelligence/vulnerability", params)

    @mcp.tool()
    def exploit_intelligence(cve_id: str = "", software: str = "") -> Dict[str, Any]:
        """
        Search for exploit information and proof-of-concepts.

        Args:
            cve_id: CVE ID to research
            software: Name of software

        Returns:
            Exploit research results including links to PoCs
        """
        params = {}
        if cve_id: params["cve_id"] = cve_id
        if software: params["software"] = software

        logger.info(f"🧠 Retrieving exploit intelligence: {cve_id or software}")
        return CySword_client.safe_get("api/intelligence/exploit", params)

    @mcp.tool()
    def payload_intelligence(vulnerability_type: str, context: str = "") -> Dict[str, Any]:
        """
        Get information and templates for security testing payloads.

        Args:
            vulnerability_type: Type of vulnerability (xss, sqli, lfi, etc.)
            context: Context where the payload will be used

        Returns:
            Payload templates and testing guidance
        """
        params = {"type": vulnerability_type}
        if context: params["context"] = context

        logger.info(f"🧠 Retrieving payload intelligence: {vulnerability_type}")
        return CySword_client.safe_get("api/intelligence/payload", params)

    @mcp.tool()
    def threat_hunting_intel(indicator: str, type: str = "ip") -> Dict[str, Any]:
        """
        Perform threat hunting intelligence gathering on indicators.

        Args:
            indicator: Indicator to research (IP, domain, hash)
            type: Type of indicator (ip, domain, hash)

        Returns:
            Threat intelligence results for the identified indicator
        """
        params = {"indicator": indicator, "type": type}
        logger.info(f"🧠 Performing threat hunting intelligence: {indicator}")
        return CySword_client.safe_get("api/intelligence/threat-hunting", params)

    @mcp.tool()
    def ai_vulnerability_research(target: str, context: str = "") -> Dict[str, Any]:
        """
        Use AI to perform deep research on a specific target for potential vulnerabilities.

        Args:
            target: Target to research (software name, version, or URL)
            context: Additional context for the research

        Returns:
            Detailed AI-generated vulnerability research report
        """
        data = {"target": target, "context": context}
        logger.info(f"🧠 Starting AI vulnerability research for {target}")
        result = CySword_client.safe_post("api/intelligence/vulnerability-research", data)

        if result.get("success"):
            logger.info(f"✅ AI research completed - Found {len(result.get('findings', []))} potential focus areas")
        else:
            logger.error(f"❌ AI research failed for {target}")

        return result

    @mcp.tool()
    def analyze_target_intelligence(target: str) -> Dict[str, Any]:
        """
        Perform intelligent target analysis and profiling using the CySword AI engine.

        Args:
            target: The target IP, domain, or application to analyze

        Returns:
            Comprehensive target profile including technology stack and attack surface
        """
        logger.info(f"🧠 Performing AI target analysis for {target}")

        result = CySword_client.safe_post("api/intelligence/analyze-target", {"target": target})

        if result.get("success"):
            profile = result.get("target_profile", {})
            logger.info(f"✅ Target analysis completed - Type: {profile.get('target_type')}, Risk: {profile.get('risk_level')}")
        else:
            logger.error(f"❌ Target analysis failed for {target}")

        return result

    @mcp.tool()
    def select_optimal_tools_ai(target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """
        Select the best tools for a specific target and objective using AI.

        Args:
            target: Target to select tools for
            objective: Objective of the operation

        Returns:
            List of recommended tools for the target
        """
        data = {"target": target, "objective": objective}
        logger.info(f"🧠 Selecting optimal tools for {target}")
        return CySword_client.safe_post("api/intelligence/select-tools", data)

    @mcp.tool()
    def optimize_tool_parameters_ai(target: str, tool: str) -> Dict[str, Any]:
        """
        Optimize tool parameters based on target profile using AI.

        Args:
            target: Target to optimize for
            tool: Tool to optimize parameters for

        Returns:
            Optimized parameters for the tool
        """
        data = {"target": target, "tool": tool}
        logger.info(f"🧠 Optimizing parameters for {tool} on {target}")
        return CySword_client.safe_post("api/intelligence/optimize-parameters", data)

    @mcp.tool()
    def create_attack_chain_ai(target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """
        Generate an intelligent attack chain for a specific target and objective.

        Args:
            target: Target to generate attack chain for
            objective: Objective of the operation (e.g., "initial_access", "data_exfiltration")

        Returns:
            Strategically planned attack chain with recommended tools and techniques
        """
        logger.info(f"🧠 Generating AI attack chain for {target} (objective: {objective})")

        data = {"target": target, "objective": objective}
        result = CySword_client.safe_post("api/intelligence/create-attack-chain", data)

        if result.get("success"):
            chain = result.get("attack_chain", {})
            logger.info(f"✅ Attack chain generated with {len(chain.get('steps', []))} strategic steps")
        else:
            logger.error(f"❌ Attack chain generation failed for {target}")

        return result

    @mcp.tool()
    def intelligent_smart_scan(target: str, objective: str = "comprehensive", max_tools: int = 5) -> Dict[str, Any]:
        """
        Execute an AI-orchestrated smart scan that adapts tool selection based on findings.

        Args:
            target: Target to scan
            objective: Scanning objective
            max_tools: Maximum number of tools to use in the chain

        Returns:
            Comprehensive scan results with AI-driven tool selection and results aggregation
        """
        logger.info(f"🧠 Initiating AI-orchestrated smart scan for {target}")

        data = {
            "target": target,
            "objective": objective,
            "max_tools": max_tools
        }
        result = CySword_client.safe_post("api/intelligence/smart-scan", data)

        if result.get("success"):
            logger.info(f"✅ Smart scan completed successfully - {len(result.get('tools_executed', []))} tools used")
        else:
            logger.error(f"❌ Smart scan failed for {target}")

        return result

    @mcp.tool()
    def detect_technologies_ai(target: str) -> Dict[str, Any]:
        """
        Use AI to detect technologies and provide technology-specific testing recommendations.

        Args:
            target: Target to analyze for technology detection

        Returns:
            Detected technologies with AI-generated testing recommendations
        """
        logger.info(f"🔍 Detecting technologies for {target}")

        data = {"target": target}
        result = CySword_client.safe_post("api/intelligence/technology-detection", data)

        if result.get("success"):
            technologies = result.get("detected_technologies", [])
            cms = result.get("cms_type")
            recommendations = result.get("technology_recommendations", {})

            tech_info = f"Technologies: {', '.join(technologies)}"
            if cms:
                tech_info += f", CMS: {cms}"

            logger.info(f"✅ Technology detection completed - {tech_info}")
            logger.info(f"📋 Generated {len(recommendations)} technology-specific recommendations")
        else:
            logger.error(f"❌ Technology detection failed for {target}")

        return result

    @mcp.tool()
    def ai_reconnaissance_workflow(target: str, depth: str = "standard") -> Dict[str, Any]:
        """
        Execute AI-driven reconnaissance workflow with intelligent tool chaining.

        Args:
            target: Target for reconnaissance
            depth: Reconnaissance depth - "surface", "standard", or "deep"

        Returns:
            Comprehensive reconnaissance results with AI-driven insights
        """
        logger.info(f"🕵️  Starting AI reconnaissance workflow for {target} (depth: {depth})")

        # First analyze the target
        analysis_result = CySword_client.safe_post("api/intelligence/analyze-target", {"target": target})

        if not analysis_result.get("success"):
            return analysis_result

        # Create attack chain for reconnaissance
        objective = "comprehensive" if depth == "deep" else "quick" if depth == "surface" else "comprehensive"
        chain_result = CySword_client.safe_post("api/intelligence/create-attack-chain", {
            "target": target,
            "objective": objective
        })

        if not chain_result.get("success"):
            return chain_result

        # Execute the reconnaissance
        scan_result = CySword_client.safe_post("api/intelligence/smart-scan", {
            "target": target,
            "objective": objective,
            "max_tools": 8 if depth == "deep" else 3 if depth == "surface" else 5
        })

        logger.info(f"✅ AI reconnaissance workflow completed for {target}")

        return {
            "success": True,
            "target": target,
            "depth": depth,
            "target_analysis": analysis_result.get("target_profile", {}),
            "attack_chain": chain_result.get("attack_chain", {}),
            "scan_results": scan_result.get("scan_results", {}),
            "timestamp": datetime.now().isoformat()
        }

    @mcp.tool()
    def ai_vulnerability_assessment(target: str, focus_areas: str = "all") -> Dict[str, Any]:
        """
        Perform AI-driven vulnerability assessment with intelligent prioritization.

        Args:
            target: Target for vulnerability assessment
            focus_areas: Comma-separated focus areas - "web", "network", "api", "all"

        Returns:
            Prioritized vulnerability assessment results with AI insights
        """
        logger.info(f"🔬 Starting AI vulnerability assessment for {target}")

        # Analyze target first
        analysis_result = CySword_client.safe_post("api/intelligence/analyze-target", {"target": target})

        if not analysis_result.get("success"):
            return analysis_result

        profile = analysis_result.get("target_profile", {})
        target_type = profile.get("target_type", "unknown")

        # Select tools based on focus areas and target type
        if focus_areas == "all":
            objective = "comprehensive"
        elif "web" in focus_areas and target_type == "web_application":
            objective = "comprehensive"
        elif "network" in focus_areas and target_type == "network_host":
            objective = "comprehensive"
        else:
            objective = "quick"

        # Execute vulnerability assessment
        scan_result = CySword_client.safe_post("api/intelligence/smart-scan", {
            "target": target,
            "objective": objective,
            "max_tools": 6
        })

        logger.info(f"✅ AI vulnerability assessment completed for {target}")

        return {
            "success": True,
            "target": target,
            "focus_areas": focus_areas,
            "target_analysis": profile,
            "vulnerability_scan": scan_result.get("scan_results", {}),
            "risk_assessment": {
                "risk_level": profile.get("risk_level", "unknown"),
                "attack_surface_score": profile.get("attack_surface_score", 0),
                "confidence_score": profile.get("confidence_score", 0)
            },
            "timestamp": datetime.now().isoformat()
        }

    @mcp.tool()
    def vulnerability_context_discovery(target: str, vulnerability: str) -> Dict[str, Any]:
        """
        Use AI to discover environmental context for a specific vulnerability.

        Args:
            target: Target system or application
            vulnerability: Identified vulnerability

        Returns:
            Contextual information for vulnerability exploitation or remediation
        """
        data = {"target": target, "vulnerability": vulnerability}
        logger.info(f"🧠 Discovering context for {vulnerability} on {target}")
        return CySword_client.safe_post("api/intelligence/vulnerability-context", data)

    @mcp.tool()
    def exploitation_likelihood_assessment(vulnerability_data: str) -> Dict[str, Any]:
        """
        Perform AI-driven assessment of exploitation likelihood for identified vulnerabilities.

        Args:
            vulnerability_data: JSON string of vulnerability information

        Returns:
            Prioritized list of vulnerabilities based on exploitation likelihood
        """
        import json
        try:
            vulns = json.loads(vulnerability_data) if isinstance(vulnerability_data, str) else vulnerability_data
            data = {"vulnerabilities": vulns}
            logger.info("🧠 Assessing exploitation likelihood for vulnerabilities")
            return CySword_client.safe_post("api/intelligence/exploit-likelihood", data)
        except Exception as e:
            logger.error(f"❌ Likelihood assessment failed: {str(e)}")
            return {"success": False, "error": str(e)}

    @mcp.tool()
    def monitor_cve_feeds(hours: int = 24, severity: str = "HIGH,CRITICAL", keywords: str = "") -> Dict[str, Any]:
        """
        Monitor CVE databases for new vulnerabilities with AI analysis.

        Args:
            hours: Number of hours to look back
            severity: Severity filter (e.g. "HIGH,CRITICAL")
            keywords: Optional keywords to filter by

        Returns:
            Latest relevant CVEs with AI exploitability analysis
        """
        data = {"hours": hours, "severity_filter": severity, "keywords": keywords}
        logger.info(f"🧠 Monitoring CVE feeds for last {hours} hours")
        return CySword_client.safe_post("api/vuln-intel/cve-monitor", data)

    @mcp.tool()
    def generate_exploit_from_cve(cve_id: str, target_os: str = "linux", target_arch: str = "x64") -> Dict[str, Any]:
        """
        Generate contextual exploits for a specific CVE and target environment.

        Args:
            cve_id: CVE ID to generate exploit for
            target_os: Target operating system
            target_arch: Target architecture

        Returns:
            Generated exploit code and documentation
        """
        data = {"cve_id": cve_id, "target_os": target_os, "target_arch": target_arch}
        logger.info(f"🧠 Generating exploit for {cve_id}")
        return CySword_client.safe_post("api/vuln-intel/exploit-generate", data)

    @mcp.tool()
    def discover_attack_chains(target_software: str, depth: int = 3) -> Dict[str, Any]:
        """
        Discover multi-stage attack possibilities for specific software.

        Args:
            target_software: Software name and version
            depth: Maximum depth of attack chain

        Returns:
            Potential multi-stage attack chains
        """
        data = {"target_software": target_software, "attack_depth": depth}
        logger.info(f"🧠 Discovering attack chains for {target_software}")
        return CySword_client.safe_post("api/vuln-intel/attack-chains", data)

    @mcp.tool()
    def correlate_threat_intelligence(indicators: str) -> Dict[str, Any]:
        """
        Aggregate and correlate threat intelligence for given indicators.

        Args:
            indicators: Comma-separated indicators (IPs, hashes, CVEs)

        Returns:
            Correlated threat intelligence report
        """
        data = {"indicators": indicators}
        logger.info(f"🧠 Correlating threat intelligence for indicators")
        return CySword_client.safe_post("api/vuln-intel/threat-feeds", data)

    @mcp.tool()
    def advanced_payload_generation(payload_type: str, context: str = "", evasion: str = "basic") -> Dict[str, Any]:
        """
        Generate advanced security testing payloads using AI.

        Args:
            payload_type: Type of payload (e.g. "revshell", "bypass")
            context: Environment context
            evasion: Evasion level

        Returns:
            Advanced contextual payload
        """
        data = {"type": payload_type, "context": context, "evasion": evasion}
        logger.info(f"🧠 Generating advanced payload: {payload_type}")
        return CySword_client.safe_post("api/ai/advanced-payload-generation", data)

    @mcp.tool()
    def ai_generate_payload(type: str, context: str = "") -> Dict[str, Any]:
        """Alias for advanced_payload_generation."""
        return advanced_payload_generation(type, context)

    @mcp.tool()
    def ai_test_payload(payload: str, target: str) -> Dict[str, Any]:
        """Test a generated payload against a simulated or safe target."""
        data = {"payload": payload, "target": target}
        return CySword_client.safe_post("api/ai/test-payload", data)

    @mcp.tool()
    def ai_generate_attack_suite(target: str) -> Dict[str, Any]:
        """Generate a complete attack suite for a target using AI."""
        data = {"target": target}
        return CySword_client.safe_post("api/ai/generate-attack-suite", data)

    @mcp.tool()
    def research_zero_day_opportunities(software: str) -> Dict[str, Any]:
        """Research potential zero-day vulnerability opportunities in software."""
        data = {"software": software}
        return CySword_client.safe_post("api/intelligence/zero-day-research", data)

    @mcp.tool()
    def vulnerability_intelligence_dashboard() -> Dict[str, Any]:
        """Get a comprehensive dashboard of vulnerability intelligence."""
        return CySword_client.safe_get("api/intelligence/dashboard")

    @mcp.tool()
    def threat_hunting_assistant(query: str) -> Dict[str, Any]:
        """Interactive threat hunting assistant for complex queries."""
        data = {"query": query}
        return CySword_client.safe_post("api/intelligence/threat-hunting-assistant", data)
