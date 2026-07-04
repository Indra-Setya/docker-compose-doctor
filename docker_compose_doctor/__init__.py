"""Static security & production-readiness auditor for Docker Compose files."""

from .rules import AuditReport, Finding, audit_compose, audit_file, render_markdown, render_text

__all__ = [
    "AuditReport",
    "Finding",
    "audit_compose",
    "audit_file",
    "render_text",
    "render_markdown",
]
__version__ = "1.0.0"
