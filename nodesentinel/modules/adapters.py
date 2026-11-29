from __future__ import annotations
import os
from typing import List
from engine import Finding, ScannerModule
from nodesentinel.modules import brute_force, headers

_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium",
             "low": "low", "informational": "info", "info": "info"}


def _convert(module, raw, endpoint):
    return Finding(
        module=module, title=raw.get("title", ""),
        severity=_SEVERITY.get(str(raw.get("severity", "info")).lower(), "info"),
        endpoint=endpoint, evidence=raw.get("evidence", ""),
        remediation=raw.get("recommendation", ""),
        finding_id=raw.get("id", ""), description=raw.get("description", ""),
        category=raw.get("category", ""))


class HeadersModule(ScannerModule):
    name = "headers"
    description = "Checks security headers, CORS policy and cookie attributes."

    def run(self) -> List[Finding]:
        raw = headers.run(self.cfg.target, self.client.session)
        return [_convert(self.name, r, self.cfg.target) for r in raw]


class BruteForceModule(ScannerModule):
    name = "bruteforce"
    description = "Bounded bad-login probe for rate limiting / lockout."

    def run(self) -> List[Finding]:
        path = self.cfg.login_path or "/login"
        prev = os.environ.get("NODESENTINEL_LOGIN_PATH")
        os.environ["NODESENTINEL_LOGIN_PATH"] = path
        try:
            raw = brute_force.run(self.cfg.target, self.client.session)
        finally:
            if prev is None:
                os.environ.pop("NODESENTINEL_LOGIN_PATH", None)
            else:
                os.environ["NODESENTINEL_LOGIN_PATH"] = prev
        return [_convert(self.name, r, self.cfg.target + path) for r in raw]