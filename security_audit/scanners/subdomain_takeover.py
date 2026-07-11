"""Subdomain-takeover fingerprinting.

When a DNS record still points at a de-provisioned cloud service (S3 bucket,
GitHub Pages, Heroku app, ...), an attacker can re-register that resource and
serve content from the victim's domain. The tell is a specific error page from
the provider on a hostname that resolves but is unclaimed.

This checks the target's own response body against known provider fingerprints —
a fast, no-DNS heuristic. Full takeover confirmation still needs a DNS/CNAME
check, so findings are flagged for manual verification.
"""

from __future__ import annotations

from ..models import Finding

CATEGORY = "Subdomain Takeover"

# provider -> signature strings that appear on an unclaimed resource.
FINGERPRINTS = {
    "AWS S3": ["NoSuchBucket", "The specified bucket does not exist"],
    "GitHub Pages": ["There isn't a GitHub Pages site here"],
    "Heroku": ["No such app", "herokucdn.com/error-pages/no-such-app.html"],
    "Fastly": ["Fastly error: unknown domain"],
    "Shopify": ["Sorry, this shop is currently unavailable"],
    "Bitbucket": ["Repository not found"],
    "Read the Docs": ["unknown to Read the Docs"],
    "Azure": ["404 Web Site not found", "This web app is stopped"],
    "Surge.sh": ["project not found"],
    "Zendesk": ["Help Center Closed"],
}


def match_fingerprint(body: str) -> str:
    if not body:
        return ""
    for provider, sigs in FINGERPRINTS.items():
        if any(sig in body for sig in sigs):
            return provider
    return ""


def check_subdomain_takeover(client, url: str) -> list[Finding]:
    try:
        r = client.get(url)
    except Exception:
        return []
    provider = match_fingerprint(r.text)
    if not provider:
        return []
    return [
        Finding(
            issue=f"Possible subdomain takeover: unclaimed {provider} resource",
            severity="High",
            category=CATEGORY,
            impact="An attacker may claim the dangling resource and serve content from "
            "this domain (phishing, cookie theft, full domain trust abuse)",
            recommendation=f"Remove the dangling DNS record or re-claim the {provider} "
            "resource; verify the CNAME target is owned",
            location=url,
            confidence=0.55,
            source="active",
            evidence=f"{provider} 'unclaimed' fingerprint present in response body",
            meta={"provider": provider, "manual_review": True},
        )
    ]
