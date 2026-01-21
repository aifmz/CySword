#!/usr/bin/env python3
"""
CySword AI API Server - Entry Point
This is a simplified entry point that imports and runs the modularized Flask application.
"""

import sys
import os

# Add current directory to path to ensure src is importable
sys.path.append(os.getcwd())

try:
    from src.api.app import app, API_PORT, DEBUG_MODE
    from src.core.output import CySwordOutput
    
    if __name__ == "__main__":
        CySwordOutput.create_banner()
        print(f"🚀 CySword AI API Server starting on port {API_PORT}...")
        app.run(host="0.0.0.0", port=API_PORT, debug=DEBUG_MODE)
        
except ImportError as e:
    print(f"❌ Error: Could not import CySword components. Ensure 'src' directory exists.")
    print(f"   Details: {str(e)}")
    sys.exit(1)
except Exception as e:
    print(f"❌ Unexpected error starting server: {str(e)}")
    sys.exit(1)
