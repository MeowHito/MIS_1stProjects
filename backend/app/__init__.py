"""Web backend for the Agentic Security Audit.

A thin FastAPI layer over the existing `security_audit` package. It does NOT
reimplement any scanning logic — it injects a tester-supplied API key into a
per-scan `ScanConfig`, runs the same `Auditor`, and streams progress to the
Next.js frontend over SSE.
"""
