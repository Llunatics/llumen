# llumen

A fast TLS certificate and HTTP security header analyzer for the command line.

Give llumen a domain — or a file full of domains — and it reports, for each
target: the certificate (subject, issuer, SANs, expiry with days-left
warnings), the negotiated TLS version and cipher, an independent
certificate-validation verdict, a graded assessment of the HTTP security
headers, and passive hints about dangling SAN hostnames that may be exposed
to subdomain takeover.

Built for quick external attack-surface triage: recon before a pentest,
a sanity check on your own fleet, or feeding an EASM inventory.

## Features

- **Certificate extraction that never gives up early** — the probe uses an
  unverified handshake first, so self-signed and expired certificates still
  yield their data instead of aborting the scan. Validation is then checked
  with a separate, fully verified handshake and reported on its own line.
- **Expiry warnings** — expired, < 7 days, and < 30 days are flagged.
- **Header grading** — Strict-Transport-Security, Content-Security-Policy,
  X-Frame-Options / `frame-ancestors`, X-Content-Type-Options,
  Referrer-Policy, and Permissions-Policy are scored on a documented
  100-point rubric and graded A+ to F, with concrete findings.
- **Directive-aware CSP evaluation** — the policy is parsed per
  directive (first occurrence wins; repeated headers intersect), not
  substring-matched. `script-src` and `object-src` fall back to
  `default-src`, `base-uri` and `frame-ancestors` do not;
  `'unsafe-inline'` / `'unsafe-eval'` only count where they govern
  scripts (a `style-src 'unsafe-inline'` is not penalized), a nonce or
  hash source neutralizes `'unsafe-inline'` as it does in CSP2+
  browsers, and wildcard or bare-scheme script sources (`*`, `https:`)
  are flagged as overly broad. A hollow policy — say, only
  `frame-ancestors` — earns no CSP points for mere presence.
- **Passive takeover hints** — SAN hostnames (other than the target itself
  and wildcards) that no longer resolve in DNS are flagged as possible
  dangling names. Passive only: no brute-forcing, no crawling, no active
  enumeration of any kind. Each lookup is timeout-bound (`--dns-timeout`,
  default: `--timeout`); a name whose lookup times out is reported
  separately as unknown and never flagged as dangling, so a slow resolver
  cannot manufacture false hints.
- **Redirect-aware header grading** — 301/302/303/307/308 responses are
  followed (up to 5 hops, loops and over-long chains reported as errors)
  and the *final* response is graded; the hop count and final URL are
  recorded in the report.
- **IP-literal SAN coverage** — for IP targets, llumen now checks that the
  certificate actually carries the IP in its SAN (as an IPAddress entry).
  A chain that verifies but does not cover the IP is reported as invalid
  for that target, with a warning.
- **Batch-friendly** — one domain or thousands; bounded worker pool,
  per-connection timeouts (dead targets are skipped in seconds), terminal
  table via Rich plus a full JSON report for scripting. Ctrl-C prints the
  partial results collected so far and exits with status 130.
- **Adversarial-input safe** — IDN names are converted to Punycode, URLs
  and `host:port` forms are normalized, malformed lines are rejected with
  a reason (never a traceback), and all server-supplied strings are
  stripped of control characters before they reach your terminal or logs.

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Llunatics/llumen.git
cd llumen
python3 -m venv .venv
.venv/bin/pip install .
```

This installs the `llumen` command. Dependencies: `rich` (terminal table)
and `cryptography` (certificate parsing). If `rich` is unavailable, llumen
falls back to a plain-text report automatically.

## Usage

```bash
# Single target
llumen example.com

# Several targets, JSON report on the side
llumen example.com github.com --json report.json

# A file with one target per line (# comments allowed)
llumen --file domains.txt

# Non-standard port / scheme / timeout tuning
llumen internal.example.com:8443 --scheme https --timeout 5

# JSON straight to stdout (no table)
llumen example.com --json -
```

Accepted input forms: `example.com`, `example.com:8443`,
`https://example.com/some/path` (path ignored), IP literals, bracketed
IPv6 (`[::1]:8443`), and internationalized names (`bücher.de`).

### Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `-f, --file PATH` | — | Read targets from a file, one per line |
| `--port N` | 443 | Default port for bare hostnames |
| `--timeout SEC` | 3.0 | Per-connection timeout |
| `--dns-timeout SEC` | = `--timeout` | Per-name timeout for dangling-SAN DNS lookups |
| `--scheme auto\|http\|https` | auto | Scheme for the header fetch (auto: https on port 443, else http, with cross-fallback) |
| `--workers N` | 8 | Parallel workers (max 16) |
| `--no-dns-check` | off | Skip the passive dangling-SAN check |
| `--json PATH` | — | Write the full report as JSON (`-` for stdout) |

Exit codes: `0` scan completed (per-target failures live in the report),
`1` the JSON report could not be written, `2` usage error / no valid
targets, `130` interrupted with Ctrl-C.

## Sample output

```
                          llumen — TLS & header report
┏━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━┓
┃ Target           ┃ Certificate       ┃ TLS     ┃ Validation ┃ Headers ┃
┡━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━┩
│ github.com:443   │ expires 2027-…    │ TLSv1.3 │ valid      │ B (72)  │
└──────────────────┴───────────────────┴─────────┴────────────┴─────────┘
== github.com:443 ==
  TLS cert : expires 2027-03-05 (…d left)
  TLS      : TLSv1.3 TLS_AES_256_GCM_SHA384
  Valid    : valid
  SANs     : github.com, www.github.com
  Headers  : grade B (72) [https 200]
  - CSP allows 'unsafe-inline' for scripts
  - missing Permissions-Policy
```

## How the header grade works

100 points total: HSTS 20 (full points need `max-age` ≥ 1 year and
`includeSubDomains`), CSP 25, framing protection 15,
`X-Content-Type-Options: nosniff` 10, a strong Referrer-Policy 10,
Permissions-Policy 10, and no version disclosure in `Server` /
`X-Powered-By` 10. Grades: A+ ≥ 95, A ≥ 85, B ≥ 70, C ≥ 55, D ≥ 40,
F below that. The rubric is a triage signal, not an audit.

The CSP 25 breaks down as: restricted `default-src` 5, inline scripts
blocked 4, no `'unsafe-eval'` for scripts 3, restricted script
sources 3, restricted effective `object-src` 5, and restricted
`base-uri` 5. Framing points come from a restrictive
`frame-ancestors` when present (it overrides X-Frame-Options, so
`frame-ancestors *` earns nothing next to `X-Frame-Options: DENY`),
otherwise from X-Frame-Options itself.

## Limitations

- **Deliberately out of scope:** cipher-suite enumeration and protocol
  downgrade testing (use testssl.sh), web crawling, active subdomain
  brute-forcing, and third-party takeover fingerprinting. The dangling-SAN
  check is a hint for manual verification, not a takeover verdict.
- Redirects are followed up to 5 hops for the header fetch (loops and
  longer chains are errors); the final response is graded and the hop
  count + final URL are recorded. A redirect to a non-HTTP(S) scheme is
  rejected, and a malformed redirect target (out-of-range port, broken
  IPv6, non-ASCII path) is reported as a clean per-target error — a
  hostile `Location` header can never crash the scan.
- For IP-literal targets, chain validation runs and the certificate's SAN
  is additionally checked for an IPAddress entry covering the target IP;
  `valid` means "chain verifies *and* the SAN covers this IP".
- The dangling-SAN check depends on the local resolver; a resolver that
  answers for every name (wildcard DNS, captive portals, intercepting
  proxies) will suppress hints. Lookups that time out are reported as
  unknown (`dns_timeouts` in JSON), never as dangling.
- Header grading is a rubric over presence and basic strength. The CSP
  check is directive-aware, but it does not judge whether an allowlisted
  host is trustworthy, whether nonces are actually unpredictable, or
  whether the policy stops XSS in a given application.

## Development

The test suite is fully offline: it mints its own certificates
(valid self-signed and expired) and serves them from local TLS/HTTP
servers on 127.0.0.1.

```bash
python3 -m venv .venv
.venv/bin/pip install rich cryptography
PYTHONPATH=. .venv/bin/python -m unittest discover -s tests
```

See [AUDIT.md](AUDIT.md) for the staged audit history, findings, and
known limitations.

## License

MIT — see [LICENSE](LICENSE).
