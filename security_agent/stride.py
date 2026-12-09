"""Map a normalised finding to STRIDE categories with an explanation.

Mapping is driven by the scanner rule id / message keywords. Each rule family has
a STRIDE category, a short reasoning template, a typical impact and remediation.
This keeps the mapping explainable rather than a black box.
"""
from __future__ import annotations
import re

# (keyword/regex, stride, reason, impact, remediation)
RULES = [
    (r"\bb101\b|assert_used|\bb311\b|random",
     ["(low-risk / code quality)"],
     "Flagged by a scanner heuristic (e.g. assert use, non-crypto random); usually not a security defect in itself.",
     "Low; depends on context.",
     "Review in context; often acceptable in tests/local code."),
    (r"b608|sql|tainted-sql|sqlalchemy|execute.*%|format.*sql",
     ["Information Disclosure", "Elevation of Privilege"],
     "User input is concatenated into a SQL statement, so an attacker can alter the query.",
     "Database read/modify, authentication bypass, data exfiltration.",
     "Use parameterised queries / bound parameters; never build SQL by string formatting."),
    (r"render_template_string|ssti|template.injection|jinja",
     ["Elevation of Privilege"],
     "User input reaches the template engine as template source, enabling expression evaluation.",
     "Server-side code execution and secret disclosure.",
     "Render static templates and pass user data as auto-escaped context, never as template text."),
    (r"xss|b703|autoescape|markupsafe|\|safe|cross.site",
     ["Tampering"],
     "Untrusted data is written into HTML without escaping.",
     "Script execution in victims' browsers; session theft.",
     "Rely on Jinja auto-escaping; remove |safe on untrusted values; sanitise HTML."),
    (r"b303|b324|md5|sha1|weak.hash|insecure.hash|b505|b501",
     ["Spoofing", "Information Disclosure"],
     "A weak or misused cryptographic primitive protects a secret or identity.",
     "Credential/secret recovery; forgery.",
     "Use strong, salted algorithms (e.g. scrypt/argon2) and verified TLS."),
    (r"secret|hardcoded|b105|b106|b107|password|token|api.key",
     ["Spoofing"],
     "A secret is hardcoded or weak, so anyone with the code can impersonate the service/user.",
     "Session forgery, account takeover.",
     "Load secrets from the environment / a secrets manager; never commit them."),
    (r"path.travers|b108|safe_join|send_file|open\(|directory.travers|lfi",
     ["Information Disclosure"],
     "A user-controlled path is used to read/write files, allowing escape from the intended folder.",
     "Disclosure or overwrite of arbitrary server files.",
     "Confine paths with safe_join; validate against an allow-list; never trust the raw name."),
    (r"debug|b201|werkzeug.debugger",
     ["Information Disclosure", "Elevation of Privilege"],
     "Debug mode exposes stack traces and the interactive debugger.",
     "Internal disclosure and potential code execution.",
     "Disable debug in anything reachable by untrusted clients."),
    (r"upload|secure_filename|content.length|file.type",
     ["Tampering"],
     "An uploaded file's name/type/size is not constrained.",
     "Malicious file storage; path control; resource exhaustion.",
     "Sanitise filenames, allow-list extensions, cap size."),
    (r"idor|authz|access.control|broken.object|missing.auth|403",
     ["Information Disclosure", "Elevation of Privilege"],
     "An object is served without checking the caller is authorised for it.",
     "Access to other users'/teams' data or actions.",
     "Enforce per-object ownership/role checks on every request."),
    (r"mass.assign|over.post|role",
     ["Elevation of Privilege"],
     "A privileged attribute is writable from user-supplied fields.",
     "Privilege escalation.",
     "Never bind privileged fields from request data; use an explicit allow-list."),
    (r"rate.limit|brute|dos|denial",
     ["Denial of Service"],
     "No throttling allows unlimited attempts.",
     "Brute force and resource exhaustion.",
     "Apply per-IP/per-account rate limiting."),
    (r"log|audit|repudiat",
     ["Repudiation"],
     "Security-relevant actions are not logged.",
     "Abuse cannot be attributed or investigated.",
     "Log authentication and authorisation events with context."),
    (r"vulnerable dependency|pip-audit|cve|ghsa|pysec",
     ["Tampering", "Information Disclosure"],
     "A dependency has a known vulnerability.",
     "Depends on the CVE; may enable RCE, DoS or disclosure.",
     "Upgrade to a fixed version; track advisories."),
]


def map_stride(finding) -> None:
    """Fill finding.stride / stride_reason / impact / remediation in place."""
    haystack = " ".join([
        finding.rule_id or "", finding.title or "", finding.message or "",
        finding.evidence or "",
    ]).lower()
    for pattern, stride, reason, impact, remediation in RULES:
        if re.search(pattern, haystack):
            finding.stride = stride
            finding.stride_reason = reason
            if not finding.impact:
                finding.impact = impact
            if not finding.remediation:
                finding.remediation = remediation
            return
    # Default: unclear category — leave for the human reviewer.
    finding.stride = ["(unmapped — needs human classification)"]
    finding.stride_reason = "No rule matched; classify manually from the code context."
