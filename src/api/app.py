#!/usr/bin/env python3
"""
CySword - API Application Factory
Registers all blueprints and initializes the Flask application.
"""

import logging
from flask import Flask, jsonify
from flask_cors import CORS

# Import blueprints
from src.api.system_endpoints import system_api
from src.api.intelligence_endpoints import intelligence_api
from src.api.security_tools import security_api
from src.api.cloud_tools import cloud_api
from src.api.network_tools import network_api
from src.api.recon_tools import recon_api
from src.api.exploit_tools import exploit_api
from src.api.forensics_tools import forensics_api
from src.api.binary_tools import binary_api
from src.api.workflow_endpoints import workflow_api

def create_app():
    """Create and configure the Flask application"""
    app = Flask(__name__)
    CORS(app)  # Enable CORS for all routes

    logger = logging.getLogger(__name__)
    logger.info("Initializing CySword API Server...")

    # Register blueprints
    app.register_blueprint(system_api)
    app.register_blueprint(intelligence_api)
    app.register_blueprint(security_api)
    app.register_blueprint(cloud_api)
    app.register_blueprint(network_api)
    app.register_blueprint(recon_api)
    app.register_blueprint(exploit_api)
    app.register_blueprint(forensics_api)
    app.register_blueprint(binary_api)
    app.register_blueprint(workflow_api)

    @app.route("/")
    def index():
        return jsonify({
            "name": "CySword API",
            "version": "2.0.0-Refactored",
            "status": "online",
            "blueprints": list(app.blueprints.keys())
        })

    return app

# Default configuration
API_PORT = 9955
DEBUG_MODE = False

app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=API_PORT, debug=DEBUG_MODE, threaded=True)
