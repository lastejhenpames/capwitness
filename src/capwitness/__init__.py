"""CapWitness: static capability evidence for agent skills and MCP tools."""
from .scanner import (
    EXPLANATIONS,
    ScanResult,
    render_html,
    render_markdown,
    render_summary,
    scan_skill_folder,
)

__all__ = [
    "EXPLANATIONS",
    "ScanResult",
    "render_html",
    "render_markdown",
    "render_summary",
    "scan_skill_folder",
]
__version__ = "0.1.0a1"
