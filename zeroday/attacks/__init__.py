"""Attack modules for the zeroday attack engine.

Importing this package side-effect registers every bundled ``AttackModule``
into ``attack._REGISTRY``. Keep this import list in sync with the module files.
"""

from __future__ import annotations

from . import access      # noqa: F401  (registers CORS/JWT/deserialization/default-creds)
from . import advanced    # noqa: F401  (registers smuggling/race/logic/tls/components)
from . import authz       # noqa: F401  (registers authenticated IDOR / mass assignment)
from . import broken_auth # noqa: F401  (registers broken-authentication proofs)
from . import browser     # noqa: F401  (registers DOM XSS / client secrets / client redirect)
from . import core        # noqa: F401  (registers the classic probe set)
from . import depth       # noqa: F401  (registers deep per-class modules)
from . import infrastructure  # noqa: F401  (registers subdomain-takeover/csrf/websocket/cache-poisoning)
from . import injection   # noqa: F401  (registers nosqli/ssti/cmdi/xxe/crlf/host-header)
from . import logic       # noqa: F401  (registers business-logic/registration-abuse/stored-xss)
from . import modern      # noqa: F401  (registers blind-sqli/graphql/prototype-pollution)
from . import reset       # noqa: F401  (registers password-reset takeover)
from . import rce         # noqa: F401  (registers file-upload/blind-cmdi/xpath/ldap)
from . import sensitive   # noqa: F401  (registers sensitive-data exposure)
from . import session_security  # noqa: F401  (registers session-cookie attack surface)
from . import waf_bypass  # noqa: F401  (registers WAF challenge detection + bypass proof)
from . import endpoint_behavior  # noqa: F401  (registers endpoint behavior matrix)
from . import hidden       # noqa: F401  (registers hidden routes / forbidden files / decode-follow / log creds / captcha / registration abuse)
from . import actions      # noqa: F401  (registers feedback rigging / policy surface / missing encoding / API-only XSS / zip slip)
from . import account_recovery  # noqa: F401  (registers security-question resets / credential lore / weak-crypto disclosure / seasonal product / data-export injection / IaC keys)
from . import finishers    # noqa: F401  (registers lore resets / password-change omission / OAuth derived passwords / typosquat disclosure / zip-slip legal overwrite)
from . import finishers2   # noqa: F401  (registers source-informed logins / ghost account / ephemeral accountant / 2FA theft / browser finishers)
from . import finishers3   # noqa: F401  (registers coupon minting / GDPR export theft / YAML bomb / cross-site imaging)
from . import finishers4   # noqa: F401  (registers content disclosures / hidden paywall / token-sale pixel / exact encoding / NFT unlock / imaginary continue code / CSP-bypass username XSS / cloud-admin JWT)
from . import finishers5   # noqa: F401  (registers JSONP email leak / CAPTCHA reuse / CSRF profile proof / nested ROT13 / leaked API key disclosure)
from . import crypto_oracle  # noqa: F401  (registers the CBC padding-oracle attack)
