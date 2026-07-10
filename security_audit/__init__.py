"""Agentic web security auditing toolkit.

A modular scanner that crawls a target, fingerprints its tech stack, correlates
known CVEs (NVD + EPSS), runs an LLM-guided adaptive pentest, validates findings
to cut false positives, tracks security posture over time, and renders a
bilingual (Thai/English) themed HTML report.

The whole project is intended for authorized security testing of your own
applications only.
"""

__version__ = "0.2.0"
__tool_name__ = "Agentic Security Audit"
