#!/usr/bin/env python3
"""
CySword Configuration - Centralized configuration for the CySword server.
"""

import os
import sys
import logging

# ============================================================================
# LOGGING CONFIGURATION
# ============================================================================

# Configure logging with fallback for permission issues
try:
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler('CySword.log')
        ]
    )
except PermissionError:
    # Fallback to console-only logging if file creation fails
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout)
        ]
    )

logger = logging.getLogger(__name__)

# ============================================================================
# API CONFIGURATION
# ============================================================================

API_PORT = int(os.environ.get('CySword_PORT', 9955))
API_HOST = os.environ.get('CySword_HOST', '127.0.0.1')
DEBUG_MODE = os.environ.get('CySword_DEBUG', 'False').lower() == 'true'

# ============================================================================
# COMMAND EXECUTION CONFIGURATION
# ============================================================================

COMMAND_TIMEOUT = int(os.environ.get('CySword_TIMEOUT', 300))  # 5 minutes default
MAX_OUTPUT_SIZE = 10 * 1024 * 1024  # 10MB max output

# ============================================================================
# CACHE CONFIGURATION
# ============================================================================

CACHE_TTL = int(os.environ.get('CySword_CACHE_TTL', 3600))  # 1 hour default
MAX_CACHE_SIZE = int(os.environ.get('CySword_MAX_CACHE_SIZE', 1000))  # Max cache entries
