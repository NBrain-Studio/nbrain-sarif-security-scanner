"""NBrain OASIS SARIF 2.1.0 & Pre-Commit Security Scanner."""
from .scanner import scan_path, render_sarif_210

__all__ = ["scan_path", "render_sarif_210"]
