#!/usr/bin/env python3
"""
CySword - Output Handler
Clean, text-based output handler for CySword operations.
"""

from typing import Dict, Any


class CySwordOutput:
    """
    CySword Output - Clean, text-based output handler.
    Removes all colors and complex visualizations.
    """
    # Simple dictionary for compatibility, keys map to empty strings (no color)
    COLORS = {
        'RESET': '', 'BOLD': '', 'DIM': '', 'ITALIC': '', 'UNDERLINE': '',
        'RED': '', 'GREEN': '', 'YELLOW': '', 'BLUE': '', 'MAGENTA': '', 'CYAN': '', 'WHITE': '',
        'BRIGHT_RED': '', 'BRIGHT_GREEN': '', 'BRIGHT_YELLOW': '', 'BRIGHT_BLUE': '', 'BRIGHT_MAGENTA': '', 'BRIGHT_CYAN': '', 'BRIGHT_WHITE': '',
        'MATRIX_GREEN': '', 'NEON_BLUE': '', 'ELECTRIC_PURPLE': '', 'FIRE_RED': '', 'CYBER_ORANGE': '', 'HACKER_RED': '',
        'TERMINAL_GRAY': '', 'PRIMARY_BORDER': '', 'ACCENT_LINE': '', 'ACCENT_GRADIENT': '',
        'VULN_CRITICAL': '', 'VULN_HIGH': '', 'VULN_MEDIUM': '', 'VULN_LOW': '', 'VULN_INFO': '',
        'TOOL_RUNNING': '', 'TOOL_SUCCESS': '', 'TOOL_FAILED': '', 'TOOL_TIMEOUT': '', 'TOOL_RECOVERY': '', 'WARNING': '', 'ERROR': '',
        'HIGHLIGHT_RED': '', 'HIGHLIGHT_YELLOW': '', 'HIGHLIGHT_GREEN': '', 'HIGHLIGHT_BLUE': '', 'HIGHLIGHT_PURPLE': '',
        'SUCCESS': '', 'CRITICAL': '', 'INFO': '', 'DEBUG': '',
        'PROGRESS_BAR': '', 'PROGRESS_EMPTY': '', 'SPINNER': '', 'PULSE': '',
        'BLOOD_RED': '', 'CRIMSON': '', 'DARK_RED': '', 'ROSE_RED': '', 'BURGUNDY': '', 'SCARLET': '', 'RUBY': ''
    }

    PROGRESS_STYLES = {
        'dots': ['.', '..', '...', ' ..', ' .'],
        'cyber': ['[|]', '[/]', '[-]', '[\\]'],
        'blocks': ['░', '▒', '▓', '█'],
        'circles': ['○', '◐', '●', '◑']
    }

    @staticmethod
    def create_banner():
        """Prints a simple text banner."""
        print("\n=== CySword Server ===\n")

    @staticmethod
    def create_progress_bar(current: int, total: int, width: int = 50, tool: str = ""):
        """Simple text progress."""
        if total > 0:
            pct = (current / total) * 100
            if current % 10 == 0: # Reduce spam
                print(f"[Progress] {tool}: {pct:.1f}% ({current}/{total})")

    @staticmethod
    def render_progress_bar(progress: float, width: int = 40, style: str = "cyber", label: str = "", eta: float = 0, speed: str = ""):
        """Simple text progress render."""
        # Only print occasionally or overwrite line if supported, but simple print is safer for logs
        pass

    @staticmethod
    def create_live_dashboard(processes: Dict[int, Dict[str, Any]]):
        """Simple text dashboard."""
        print("\n--- CySword Live Dashboard ---")
        if not processes:
            print("No active processes.")
        for pid, data in processes.items():
            print(f"PID: {pid} | Status: {data.get('status')} | Command: {data.get('command')}")
        print("------------------------------\n")

    @staticmethod
    def format_vulnerability_card(vuln_data: Dict[str, Any]):
        """Simple text vulnerability format."""
        print(f"\n[VULN] {vuln_data.get('name')} ({vuln_data.get('severity')})")
        print(f"       {vuln_data.get('description')}")

    @staticmethod
    def format_error_card(error_type: str, tool_name: str, error_message: str, recovery_action: str = ""):
        """Simple text error format."""
        print(f"\n[ERROR] Tool: {tool_name} | Type: {error_type}")
        print(f"        Message: {error_message}")
        if recovery_action:
            print(f"        Recovery: {recovery_action}")

    @staticmethod
    def format_tool_status(tool_name: str, status: str, target: str = "", progress: float = 0.0):
        """Simple text status."""
        print(f"[TOOL] {tool_name}: {status} (Target: {target})")

    @staticmethod
    def format_highlighted_text(text: str, highlight_type: str = "RED"):
        return f"[{text}]"

    @staticmethod
    def format_vulnerability_severity(severity: str, count: int = 0):
        return f"{severity.upper()}: {count}"

    @staticmethod
    def create_section_header(title: str, icon: str = "", color: str = ""):
        print(f"\n--- {title} ---\n")

    @staticmethod
    def format_command_execution(command: str, status: str, duration: float = 0.0):
        print(f"[EXEC] {command} -> {status} ({duration:.2f}s)")