"""Scans container images with Trivy as Temporal activities, for Seizu.

The payloads come from ``seizu_trivy_worker_plugin``, the package Seizu loads.
Trivy is run as a command.
"""

from pathlib import Path

_version_file = Path(__file__).with_name("_version")
__version__ = _version_file.read_text(encoding="ascii").strip() if _version_file.is_file() else "dev"
