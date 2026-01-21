# Testing module
"""
Testing frameworks for HTTP and browser-based security testing.
"""

from .http_framework import HTTPTestingFramework, http_framework
from .browser_agent import BrowserAgent, browser_agent

__all__ = [
    'HTTPTestingFramework', 'http_framework',
    'BrowserAgent', 'browser_agent'
]
