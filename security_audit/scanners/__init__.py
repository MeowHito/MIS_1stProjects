"""Individual security check modules.

Each check is a function ``check(client, url) -> list[Finding]`` so the
orchestrator can run them uniformly.
"""

from .headers import check_security_headers
from .ssl_tls import check_ssl_tls
from .cookies import check_cookie_security
from .info_disclosure import check_information_disclosure
from .cors import check_cors_policy
from .well_known import check_well_known
from .host_header import check_host_header
from .subdomain_takeover import check_subdomain_takeover
from .jwt_scan import check_jwt

__all__ = [
    "check_security_headers",
    "check_ssl_tls",
    "check_cookie_security",
    "check_information_disclosure",
    "check_cors_policy",
    "check_well_known",
    "check_host_header",
    "check_subdomain_takeover",
    "check_jwt",
]
