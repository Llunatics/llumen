"""HTTP security header fetching and grading.

Presence and basic strength of the standard defensive header set:
Strict-Transport-Security, Content-Security-Policy, X-Frame-Options
(or CSP ``frame-ancestors``), X-Content-Type-Options, Referrer-Policy,
and Permissions-Policy. Version disclosure via ``Server`` /
``X-Powered-By`` costs a few points.

The CSP check is directive-aware: directives are parsed (first
occurrence wins, per spec), fetch directives fall back to
``default-src`` where the spec says they do (``script-src``,
``object-src``) and not where it does not (``base-uri``,
``frame-ancestors``), ``'unsafe-inline'``/``'unsafe-eval'`` only count
where they govern scripts (not, say, ``style-src``), and a nonce or
hash source neutralizes ``'unsafe-inline'`` for script elements, as
CSP2+ browsers ignore it then. The rubric is intentionally simple,
documented, and deterministic — it is a triage signal, not a
substitute for a full web security audit.
"""

from __future__ import annotations

import http.client
import re
import ssl
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from . import __version__
from .targets import Target

# Redirect statuses worth following (3xx with a Location header).
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 5

# Rubric (sums to 100)
POINTS = {
    "hsts": 20,
    "csp": 25,
    "framing": 15,
    "content_type": 10,
    "referrer": 10,
    "permissions": 10,
    "no_disclosure": 10,
}

STRONG_REFERRER = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}

HSTS_STRONG_AGE = 31_536_000  # one year

# CSP sub-rubric (sums to POINTS["csp"] = 25). Presence alone earns
# nothing: a policy that only sets frame-ancestors, for example, does
# not restrict scripts at all and scores 0 here (framing is graded
# separately). 'unsafe-inline' in style-src is not penalized — style
# injection is a far weaker primitive than script injection, and
# flagging it drowned the script signal in noise.
CSP_POINTS = {
    "default_src": 5,  # default-src present and not overly broad
    "script_inline": 4,  # inline scripts blocked (or nonce/hash-gated)
    "script_eval": 3,  # 'unsafe-eval' absent from effective script-src
    "script_sources": 3,  # script sources restricted (no */scheme:)
    "object_src": 5,  # effective object-src restricted
    "base_uri": 5,  # base-uri present and restricted (no fallback)
}

# Fallback chains for fetch directives (CSP spec): the first directive
# present in the policy governs. base-uri and frame-ancestors are
# deliberately absent — they never fall back to default-src.
_CSP_FALLBACKS = {
    "script-src": ("script-src", "default-src"),
    "script-src-elem": ("script-src-elem", "script-src", "default-src"),
    "script-src-attr": ("script-src-attr", "script-src", "default-src"),
    "object-src": ("object-src", "default-src"),
}

_DIRECTIVE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_SCHEME_SOURCE_RE = re.compile(r"^[a-z][a-z0-9+.-]*:$")
_NONCE_OR_HASH_RE = re.compile(
    r"^'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/=_-]{8,}'$"
)


@dataclass
class HeaderResult:
    target: str
    ok: bool = False
    error: str | None = None
    scheme: str = ""
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    score: int | None = None
    grade: str = ""
    findings: list[str] = field(default_factory=list)
    redirects: int = 0
    final_url: str | None = None


def grade_for_score(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _parse_hsts(value: str) -> tuple[int | None, bool]:
    max_age = None
    include_sub = False
    for part in value.split(";"):
        part = part.strip().lower()
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1].strip().strip('"'))
            except ValueError:
                max_age = None
        elif part == "includesubdomains":
            include_sub = True
    return max_age, include_sub


def parse_csp(value: str) -> list[dict[str, list[str]]]:
    """Parse a Content-Security-Policy header value into policies.

    Repeated CSP headers arrive combined with ``", "`` (see
    ``_request_once``); a comma therefore separates policies, which
    browsers enforce as an intersection. Within a policy, directives
    are ``;``-separated, names are case-insensitive, and the first
    occurrence of a directive wins (later duplicates are ignored by
    browsers, so they are ignored here). Source tokens are
    lower-cased: keywords, schemes, and hosts are case-insensitive,
    and nonce/hash values are only checked for shape. Policies with
    no recognizable directive are dropped.
    """
    policies: list[dict[str, list[str]]] = []
    for raw_policy in value.split(","):
        policy: dict[str, list[str]] = {}
        for raw_directive in raw_policy.split(";"):
            tokens = raw_directive.split()
            if not tokens:
                continue
            name = tokens[0].lower()
            if not _DIRECTIVE_NAME_RE.match(name) or name in policy:
                continue
            policy[name] = [token.lower() for token in tokens[1:]]
        if policy:
            policies.append(policy)
    return policies


def _effective_sources(
    policy: dict[str, list[str]], directive: str
) -> list[str] | None:
    """Source list governing ``directive``, following CSP fallbacks.

    Returns None when no directive in the fallback chain is present
    (the resource type is unrestricted by this policy). An explicitly
    present but empty directive returns ``[]`` — browsers treat it as
    invalid, so it earns no credit anywhere below.
    """
    for name in _CSP_FALLBACKS.get(directive, (directive,)):
        if name in policy:
            return policy[name]
    return None


def _is_broad_source(token: str) -> bool:
    """True for sources that allow (almost) any origin: ``*``, a bare
    scheme (``https:``, ``data:``, ...), or a wildcard host
    (``https://*``). A subdomain wildcard (``*.example.com``) is a
    specific trust decision and does not count as broad."""
    if token == "*" or _SCHEME_SOURCE_RE.match(token):
        return True
    if "://" in token:
        host = token.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        return host == "*"
    return False


def _restricted(sources: list[str] | None) -> bool:
    """True when a source list actually restricts its resource type."""
    return bool(sources) and not any(_is_broad_source(s) for s in sources)


def _inline_blocked(
    sources: list[str] | None, *, nonce_neutralizes: bool
) -> bool:
    """True when a source list blocks inline content.

    ``'unsafe-inline'`` is ignored by CSP2+ browsers when a nonce or
    hash source is present in the same list (script/style elements);
    it is never neutralized for event-handler attributes, hence the
    flag.
    """
    if not sources:
        return False
    if "'unsafe-inline'" not in sources:
        return True
    return nonce_neutralizes and any(
        _NONCE_OR_HASH_RE.match(s) for s in sources
    )


def _grade_csp(policies: list[dict[str, list[str]]]) -> tuple[int, list[str]]:
    """Score parsed CSP policies against CSP_POINTS.

    Multiple policies intersect, so each protection passes when *any*
    policy enforces it: a second policy allowing inline scripts does
    not reopen what the first one blocks.
    """
    findings: list[str] = []
    score = 0

    def any_policy(predicate) -> bool:
        return any(predicate(policy) for policy in policies)

    # --- default-src: the catch-all for fetch directives
    if any_policy(lambda p: _restricted(p.get("default-src"))):
        score += CSP_POINTS["default_src"]
    elif any_policy(lambda p: "default-src" in p):
        findings.append(
            "CSP default-src is empty or overly broad (wildcard/scheme source)"
        )
    else:
        findings.append("CSP missing default-src")

    # --- scripts: inline, eval, and external sources
    script_lists = [_effective_sources(p, "script-src") for p in policies]
    if not any(script_lists):
        findings.append(
            "CSP does not restrict scripts (no effective script-src/default-src)"
        )
    else:
        # Inline script elements follow script-src-elem, event-handler
        # attributes follow script-src-attr; both must block inline. A
        # nonce/hash neutralizes 'unsafe-inline' in the list it sits
        # in — including when that list is script-src governing both
        # by fallback (the standard backward-compatible pattern) —
        # but not in an explicit script-src-attr, whose handlers
        # cannot carry a nonce.
        def inline_blocked(policy: dict[str, list[str]]) -> bool:
            return _inline_blocked(
                _effective_sources(policy, "script-src-elem"),
                nonce_neutralizes=True,
            ) and _inline_blocked(
                _effective_sources(policy, "script-src-attr"),
                nonce_neutralizes="script-src-attr" not in policy,
            )

        if any_policy(inline_blocked):
            score += CSP_POINTS["script_inline"]
        else:
            findings.append("CSP allows 'unsafe-inline' for scripts")
        if any_policy(
            lambda p: bool(_effective_sources(p, "script-src"))
            and "'unsafe-eval'"
            not in (_effective_sources(p, "script-src") or [])
        ):
            score += CSP_POINTS["script_eval"]
        else:
            findings.append("CSP allows 'unsafe-eval' for scripts")
        if any_policy(
            lambda p: _restricted(_effective_sources(p, "script-src-elem"))
        ):
            score += CSP_POINTS["script_sources"]
        else:
            findings.append(
                "CSP script sources are overly broad (wildcard/scheme source)"
            )

    # --- object-src (falls back to default-src): plugin content
    if any_policy(lambda p: _restricted(_effective_sources(p, "object-src"))):
        score += CSP_POINTS["object_src"]
    elif any_policy(lambda p: _effective_sources(p, "object-src") is not None):
        findings.append(
            "CSP object-src is empty or overly broad (wildcard/scheme source)"
        )
    else:
        findings.append("CSP missing object-src (and no default-src fallback)")

    # --- base-uri (no fallback): <base> tag injection
    if any_policy(lambda p: _restricted(p.get("base-uri"))):
        score += CSP_POINTS["base_uri"]
    elif any_policy(lambda p: "base-uri" in p):
        findings.append(
            "CSP base-uri is empty or overly broad (wildcard/scheme source)"
        )
    else:
        findings.append("CSP missing base-uri")

    return score, findings


def grade_headers(headers: dict[str, str]) -> tuple[int, list[str]]:
    """Grade a header dict (names must already be lower-cased)."""
    findings: list[str] = []
    score = 0

    # --- HSTS (only meaningful over HTTPS, graded on presence/strength)
    hsts = headers.get("strict-transport-security")
    if hsts:
        max_age, include_sub = _parse_hsts(hsts)
        if max_age is not None and max_age >= HSTS_STRONG_AGE and include_sub:
            score += POINTS["hsts"]
        elif max_age is not None and max_age > 0:
            score += POINTS["hsts"] // 2
            findings.append(
                "HSTS present but weak (max-age < 1 year or missing includeSubDomains)"
            )
        else:
            findings.append("HSTS present but max-age missing/invalid")
    else:
        findings.append("missing Strict-Transport-Security")

    # --- CSP (directive-aware; see _grade_csp)
    csp = headers.get("content-security-policy", "")
    policies = parse_csp(csp) if csp.strip() else []
    if policies:
        csp_score, csp_findings = _grade_csp(policies)
        score += csp_score
        findings.extend(csp_findings)
    elif headers.get("content-security-policy-report-only"):
        findings.append(
            "Content-Security-Policy is report-only (not enforced)"
        )
    else:
        findings.append("missing Content-Security-Policy")

    # --- Framing protection: CSP frame-ancestors, else X-Frame-Options.
    # frame-ancestors never falls back to default-src, and where it is
    # present it overrides X-Frame-Options in modern browsers — so a
    # permissive frame-ancestors (*) earns nothing even next to
    # X-Frame-Options: DENY. With several policies (intersection), one
    # restrictive frame-ancestors is enough.
    xfo = headers.get("x-frame-options", "").strip().upper()
    frame_lists = [
        policy["frame-ancestors"]
        for policy in policies
        if policy.get("frame-ancestors")
    ]
    if any(_restricted(sources) for sources in frame_lists):
        score += POINTS["framing"]
    elif frame_lists:
        findings.append("CSP frame-ancestors allows framing by any origin")
    elif xfo in ("DENY", "SAMEORIGIN"):
        score += POINTS["framing"]
    elif xfo:
        score += POINTS["framing"] // 2
        findings.append(f"X-Frame-Options has unusual value: {xfo!r}")
    else:
        findings.append("missing framing protection (X-Frame-Options / frame-ancestors)")

    # --- X-Content-Type-Options
    xcto = headers.get("x-content-type-options", "").strip().lower()
    if xcto == "nosniff":
        score += POINTS["content_type"]
    elif xcto:
        findings.append(f"X-Content-Type-Options is not 'nosniff': {xcto!r}")
    else:
        findings.append("missing X-Content-Type-Options")

    # --- Referrer-Policy
    referrer = headers.get("referrer-policy", "").strip().lower()
    if referrer in STRONG_REFERRER:
        score += POINTS["referrer"]
    elif referrer:
        score += POINTS["referrer"] // 2
        findings.append(f"Referrer-Policy is permissive: {referrer!r}")
    else:
        findings.append("missing Referrer-Policy")

    # --- Permissions-Policy
    if headers.get("permissions-policy"):
        score += POINTS["permissions"]
    else:
        findings.append("missing Permissions-Policy")

    # --- Version disclosure
    disclosed = [
        name
        for name in ("server", "x-powered-by")
        if headers.get(name) and any(ch.isdigit() for ch in headers[name])
    ]
    if not disclosed:
        score += POINTS["no_disclosure"]
    else:
        findings.append(
            "version disclosure in header(s): " + ", ".join(disclosed)
        )

    return score, findings


def _url_for(scheme: str, host: str, port: int, path: str = "/") -> str:
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}:{port}{path}"


def _request_once(
    host: str, port: int, scheme: str, method: str, timeout: float, path: str = "/"
) -> tuple[int, dict[str, str], str | None]:
    """One request; returns (status, headers, Location or None).

    The response body is never read: only headers are graded, and
    draining the body would let a hostile or broken server stall the
    scan indefinitely (slow-drip / endless body); the socket is simply
    closed in the finally block.
    """
    if scheme == "https":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(
            method,
            path,
            headers={"User-Agent": f"llumen/{__version__}", "Accept": "*/*"},
        )
        resp = conn.getresponse()
        raw_headers: dict[str, str] = {}
        for name, value in resp.getheaders():
            key = name.lower()
            # Repeated headers (notably CSP) combine per RFC 9110.
            raw_headers[key] = (
                f"{raw_headers[key]}, {value}" if key in raw_headers else value
            )
        return resp.status, raw_headers, resp.getheader("Location")
    finally:
        conn.close()


def fetch_headers(
    target: Target,
    timeout: float = 3.0,
    scheme: str = "auto",
    max_redirects: int = MAX_REDIRECTS,
) -> HeaderResult:
    """Fetch and grade headers for one target, following redirects.

    Redirects (301/302/303/307/308 with a Location header) are followed
    up to ``max_redirects`` hops; the *final* response is graded and
    the hop count + final URL are recorded. Relative locations are
    resolved against the current URL; cross-host and http<->https hops
    are followed, but only http/https schemes. Redirect loops and
    over-long chains are reported as errors instead of graded.
    Never raises for network problems.
    """
    result = HeaderResult(target=str(target))
    if scheme == "auto":
        scheme = "https" if target.port == 443 else "http"
    result.scheme = scheme
    current = _url_for(scheme, target.host, target.port)
    method = "HEAD"
    redirects = 0
    seen: set[str] = set()
    https_fallback_tried = False

    while True:
        try:
            parts = urlsplit(current)
            # .hostname/.port raise ValueError on a malformed redirect
            # target (out-of-range port, broken IPv6 bracket); a hostile
            # Location header must yield a clean error, never a crash.
            host = parts.hostname or target.host
            port = (
                parts.port
                if parts.port is not None
                else (443 if parts.scheme == "https" else 80)
            )
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
        except ValueError as exc:
            result.error = f"invalid URL in redirect chain: {exc}"
            return result
        try:
            status, headers, location = _request_once(
                host, port, parts.scheme, method, timeout, path
            )
        except (
            http.client.HTTPException,
            OSError,
            ssl.SSLError,
            ValueError,  # e.g. UnicodeEncodeError for a non-ASCII path
        ) as exc:
            # First-hop plain HTTP failed; the port might still speak TLS.
            if (
                not https_fallback_tried
                and redirects == 0
                and parts.scheme == "http"
            ):
                https_fallback_tried = True
                current = _url_for("https", target.host, target.port)
                result.scheme = "https"
                continue
            result.error = f"header fetch failed: {exc}"
            return result

        if status in (405, 501) and method == "HEAD":
            # HEAD unsupported -> retry the same URL with GET.
            method = "GET"
            continue

        if status in REDIRECT_STATUSES and location:
            if redirects >= max_redirects:
                result.error = f"too many redirects (>{max_redirects})"
                return result
            try:
                nxt = urljoin(current, location)
            except ValueError as exc:
                result.error = f"invalid redirect target: {exc}"
                return result
            if urlsplit(nxt).scheme not in ("http", "https"):
                result.error = (
                    f"redirect to unsupported scheme: "
                    f"{urlsplit(nxt).scheme!r}"
                )
                return result
            if nxt in seen:
                result.error = f"redirect loop detected at {nxt}"
                return result
            seen.add(current)
            current = nxt
            redirects += 1
            if status == 303:
                method = "GET"
            continue

        result.ok = True
        result.status = status
        result.headers = headers
        result.redirects = redirects
        result.final_url = current
        result.scheme = parts.scheme
        result.score, result.findings = grade_headers(headers)
        result.grade = grade_for_score(result.score)
        return result
