#!/usr/bin/env python3
#apt install -y python3-dnspython
#
# Single email
#python3 smtp_verify.py user@example.com
#
# Bulk from file, JSON output
#python3 smtp_verify.py -f emails.txt -j -o results.json
#
# Bulk from file, simple text output ("email:status" per line)
#python3 smtp_verify.py -f emails.txt -T results.txt
#
# Custom concurrency & sender
#python3 smtp_verify.py -c 20 -s check@mydomain.com user@aol.com user@yahoo.com
#
#Debug
#python3 smtp_verify.py -v


"""
SMTP Email Verification Script with TLS Support
Based on: "SMTP Verification: Advanced Email Validation Techniques" by Babar Al-Amin

Enhancements over the article:
- Full TLS support (STARTTLS upgrade + direct SMTP_SSL fallback)
- Multi-port strategy: 25 -> 587 -> 465 (configurable via --ports)
- Proper MX record DNS lookup via dnspython
- Comprehensive error categorization (temporary / permanent / greylisting)
- Sliding-window rate limiter
- Server response security analysis
- Batch verification with concurrency control
- CLI interface with verbose mode
"""

import asyncio
import argparse
import json
import os
import re
import socket
import ssl
import sys
import time
from dataclasses import dataclass, field, asdict
from email.utils import parseaddr
from typing import List, Dict, Optional, Tuple

import dns.resolver
import smtplib
from smtplib import SMTPServerDisconnected, SMTPResponseException


# ──────────────────────────── Configuration ────────────────────────────

__version__ = "1.3-fixed"

DEFAULT_TIMEOUT = 10          # seconds — overall SMTP session
CONNECT_TIMEOUT = 5           # seconds — TCP + banner
COMMAND_TIMEOUT = 3           # seconds — per SMTP command
MAX_CONCURRENT = 10           # parallel verifications
RATE_LIMIT_PER_SEC = 2        # max verifications per second per MX host
SENDER_EMAIL = "verify@example.com"  # MAIL FROM value
TLS_MIN_VERSION = None        # None = let Python decide (TLS 1.2+)

# Port strategies tried in order when connecting to an MX host.
# Each entry is (port, use_ssl).  use_ssl=True means SMTP_SSL (implicit TLS).
# use_ssl=False means plain SMTP then attempt STARTTLS upgrade.
DEFAULT_PORT_STRATEGY = [
    (25,  False),   # Standard MX port -- plaintext then STARTTLS
    (587, False),   # Mail submission -- plaintext then STARTTLS (ISP-friendly)
    (465, True),    # Implicit TLS / SMTPS (less common on MX hosts)
]


# ──────────────────────────── Data Classes ─────────────────────────────

@dataclass
class VerifyResult:
    email: str
    valid: bool
    step: str                       # last successful step
    reason: str = ""
    code: Optional[int] = None
    message: str = ""
    mx_host: str = ""
    tls_used: bool = False
    tls_version: str = ""
    error_category: str = ""
    security_flags: Dict = field(default_factory=dict)
    duration_ms: int = 0


# ──────────────────────────── Error Categories ─────────────────────────

ERROR_CATEGORIES: Dict[str, List[int]] = {
    "temp_error":  [450, 451, 452, 447, 421, 432, 442],
    "perm_error":  [500, 501, 503, 550, 551, 552, 553, 554],
    "grey_list":   [451, 452],
}


def categorize_error(code: int) -> str:
    """Return the broad category for an SMTP response code."""
    for cat, codes in ERROR_CATEGORIES.items():
        if code in codes:
            return cat
    if 400 <= code < 500:
        return "temp_error"
    if 500 <= code < 600:
        return "perm_error"
    return "unknown"


# ──────────────────────────── Security Analysis ────────────────────────

_SECURITY_PATTERNS = {
    "block_risk":  re.compile(r"blocked|blacklist|spam|abuse", re.I),
    "rate_limit":  re.compile(r"too many|rate.limit|try again later", re.I),
    "temp_fail":   re.compile(r"try again|temporarily|greylist", re.I),
}


def analyze_server_response(response: str) -> Dict[str, bool]:
    """Flag security-relevant patterns in an SMTP response string."""
    return {
        category: bool(pattern.search(response))
        for category, pattern in _SECURITY_PATTERNS.items()
    }


# ──────────────────────────── Rate Limiter ─────────────────────────────

class RateLimiter:
    """Sliding-window rate limiter (per-key)."""

    def __init__(self, max_per_second: int = RATE_LIMIT_PER_SEC):
        self.max_per_second = max_per_second
        self._buckets: Dict[str, List[float]] = {}

    async def wait(self, key: str = "global"):
        now = time.monotonic()
        bucket = self._buckets.setdefault(key, [])
        # Prune entries older than 1 s
        self._buckets[key] = bucket = [ts for ts in bucket if now - ts <= 1.0]
        if len(bucket) >= self.max_per_second:
            sleep_time = 1.0 - (now - bucket[0])
            if sleep_time > 0:
                await asyncio.sleep(sleep_time)
        bucket.append(time.monotonic())


# ──────────────────────────── MX Lookup ────────────────────────────────

async def get_mx_records(domain: str, timeout: float = CONNECT_TIMEOUT) -> List[Tuple[str, int]]:
    """
    Return a list of (mx_host, priority) sorted by priority (lowest first).
    Falls back to the domain's A record when no MX records exist.
    """
    loop = asyncio.get_running_loop()

    try:
        answers = await loop.run_in_executor(
            None,
            lambda: list(dns.resolver.resolve(domain, "MX", lifetime=timeout))
        )
        records = [(str(r.exchange).rstrip("."), r.preference) for r in answers]
        records.sort(key=lambda x: x[1])
        return records
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        pass
    except Exception:
        pass

    # Fallback: try A record
    try:
        answers = await loop.run_in_executor(
            None,
            lambda: list(dns.resolver.resolve(domain, "A", lifetime=timeout))
        )
        return [(str(r).rstrip("."), 0) for r in answers]
    except Exception:
        return []


# ──────────────────────────── TLS Helpers ──────────────────────────────

def _tls_info(smtp_obj: smtplib.SMTP) -> Tuple[bool, str]:
    """Return (tls_active, tls_version_string) from an SMTP connection."""
    try:
        sock = smtp_obj.sock
        if sock is None:
            return (False, "")
        if hasattr(sock, "version") and sock.version():
            return (True, sock.version())
        # SSLSocket after starttls wraps the original socket
        if hasattr(sock, "_sock") and hasattr(sock._sock, "version"):
            ver = sock._sock.version()
            if ver:
                return (True, ver)
    except Exception:
        pass
    return (False, "")


def _do_ehlo(smtp_obj: smtplib.SMTP) -> Tuple[int, str]:
    """Send EHLO, falling back to HELO when EHLO errors or is rejected."""
    code, msg = 0, "EHLO/HELO failed"
    try:
        code, msg = smtp_obj.ehlo()
        if code == 250:
            return (code, msg)
    except Exception:
        pass
    try:
        code, msg = smtp_obj.helo()
        return (code, msg)
    except Exception:
        return (code, msg)


_SSL_CERT_ERROR = getattr(ssl, "SSLCertVerificationError", ssl.SSLError)

# Optional extra PEM CA bundles (CLI --ca-file) loaded into STRICT contexts.
# Useful when a server omits an intermediate CA from its TLS chain.
EXTRA_CA_FILES: List[str] = []


def _tls_context(verify: bool = True) -> ssl.SSLContext:
    """Build the SSL context for SMTP TLS.

    verify=True  → full certificate + hostname validation against the system
                    store, supplemented with certifi's CA bundle when available
                    (fixes "unable to get local issuer certificate" on systems
                    with an incomplete trust store).
    verify=False → permissive: still encrypted, but no chain/hostname checks
                    (acceptable fallback for a verification probe).
    """
    context = ssl.create_default_context()
    if verify:
        try:
            import certifi
            context.load_verify_locations(cafile=certifi.where())
        except Exception:
            pass
        for extra in EXTRA_CA_FILES:
            try:
                context.load_verify_locations(cafile=extra)
            except Exception:
                pass
    else:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if TLS_MIN_VERSION:
        try:
            context.minimum_version = TLS_MIN_VERSION
        except Exception:
            pass
    return context


def _sock_alive(smtp_obj: Optional[smtplib.SMTP]) -> bool:
    """True when the SMTP object still holds a usable socket.

    NOTE: after a failed TLS handshake the SSLSocket closes itself, but
    smtplib keeps referencing it — smtp.sock is NOT None, it is a closed
    object whose fileno() is -1. A bare `sock is None` check therefore
    misses dead connections (which is why an in-place 'lax retry' after a
    failed handshake always raised "Server not connected").
    """
    try:
        if smtp_obj is None or smtp_obj.sock is None:
            return False
        return smtp_obj.sock.fileno() != -1
    except Exception:
        return False


def _create_smtp_ssl(mx_host: str, port: int = 465, timeout: int = CONNECT_TIMEOUT,
                     verify: bool = True) -> smtplib.SMTP:
    """Open a direct TLS connection on an implicit-TLS port (e.g. 465)."""
    return smtplib.SMTP_SSL(mx_host, port=port, timeout=timeout,
                            context=_tls_context(verify=verify))


def _starttls(smtp_obj: smtplib.SMTP, hostname: str = "",
              verify: bool = True) -> Tuple[bool, str]:
    """Attempt ONE STARTTLS upgrade on an existing plaintext connection.

    Returns (tls_active, tls_version_or_error). The CALLER must handle
    reconnect + one retry with verify=False: a second starttls() on the
    same object after a failed handshake can never succeed, because the
    SSL layer has already torn down the underlying socket.
    """
    if hostname:
        # connect() targeted an IP; use the MX hostname for SNI + cert check
        smtp_obj._host = hostname

    try:
        smtp_obj.starttls(context=_tls_context(verify=verify))
        return _tls_info(smtp_obj)
    except smtplib.SMTPNotSupportedError:
        return (False, "STARTTLS not supported")
    except Exception as exc:
        return (False, f"{type(exc).__name__}: {exc}")


def _fmt(msg) -> str:
    """Safely format an SMTP response message (bytes or str)."""
    if isinstance(msg, bytes):
        return msg.decode(errors="replace")
    return str(msg)


# ──────────────────────────── Core Verifier ────────────────────────────

class SMTPVerifier:
    """
    Verifies a single email address via the full SMTP dialogue:
        CONNECT → EHLO → STARTTLS (or SMTP_SSL) → EHLO → MAIL FROM → RCPT TO → QUIT
    """

    def __init__(self, timeout: int = DEFAULT_TIMEOUT,
                 sender: str = SENDER_EMAIL,
                 rate_limiter: Optional[RateLimiter] = None,
                 verbose: bool = False,
                 port_strategy: Optional[list] = None):
        self.timeout = timeout
        self.sender = sender
        self.rate_limiter = rate_limiter or RateLimiter()
        self.verbose = verbose
        self.port_strategy = port_strategy or DEFAULT_PORT_STRATEGY

    def _log(self, email: str, msg: str):
        if self.verbose:
            print(f"  [{email}] {msg}", file=sys.stderr, flush=True)

    # ---- public API ---------------------------------------------------

    async def verify(self, email: str) -> VerifyResult:
        start = time.monotonic()
        _, addr = parseaddr(email)
        if "@" not in addr:
            return self._result(email, start, valid=False, step="parse",
                                reason="Invalid email address")

        local, domain = addr.rsplit("@", 1)
        if not domain:
            return self._result(email, start, valid=False, step="parse",
                                reason="Missing domain part")

        # MX lookup
        self._log(email, f"Looking up MX records for {domain}...")
        mx_records = await get_mx_records(domain)
        if not mx_records:
            self._log(email, "No MX or A records found")
            return self._result(email, start, valid=False, step="mx_lookup",
                                reason="No MX or A records found")
        self._log(email, "Found MX records: " +
                  ", ".join(f"{h} (prio {p})" for h, p in mx_records))

        # Try each MX host in priority order
        last_result = None
        for mx_host, _priority in mx_records:
            await self.rate_limiter.wait(mx_host)
            result = await self._verify_via_mx(email, mx_host, start)
            if result.valid or result.error_category not in ("temp_error", "conn_error"):
                return result
            last_result = result  # temp error / connection failure → try next MX

        return last_result or self._result(email, start, valid=False, step="mx_exhausted",
                                            reason="All MX hosts failed")

    # ---- SMTP dialogue ------------------------------------------------

    async def _verify_via_mx(self, email: str, mx_host: str,
                              start: float) -> VerifyResult:
        last_connect_error = ""
        tried_ports: List[str] = []
        had_connect_timeout = False
        had_tls_cert_failure = False

        for port, use_ssl in self.port_strategy:
            smtp = None
            tried_ports.append(f"{port} ({'SSL' if use_ssl else 'STARTTLS'})")
            try:
                mode = "SSL" if use_ssl else "plaintext"
                self._log(email, f"Connecting to {mx_host}:{port} ({mode})...")

                # Resolve to IPv4 only — avoids Errno 101 on hosts without IPv6
                mx_ip = await self._resolve_ipv4(mx_host)
                connect_target = mx_ip if mx_ip else mx_host
                if mx_ip:
                    self._log(email, f"Resolved {mx_host} -> {mx_ip} (IPv4)")

                if use_ssl:
                    # ── Implicit TLS (SMTPS): constructor connects + handshakes ──
                    try:
                        smtp = _create_smtp_ssl(connect_target, port=port,
                                                timeout=CONNECT_TIMEOUT, verify=True)
                    except _SSL_CERT_ERROR as exc:
                        had_tls_cert_failure = True
                        self._log(email, f"SSL certificate verify failed (strict): {exc}")
                        self._log(email, "Retrying implicit TLS without certificate verification...")
                        smtp = _create_smtp_ssl(connect_target, port=port,
                                                timeout=CONNECT_TIMEOUT, verify=False)
                    try:
                        smtp.sock.settimeout(self.timeout)
                    except Exception:
                        pass
                    tls_used, tls_version = _tls_info(smtp)
                    self._log(email, f"SSL active. TLS: {tls_version or 'unknown'}")
                else:
                    # ── Plaintext path: connect → banner → EHLO → STARTTLS ──
                    smtp = smtplib.SMTP(timeout=CONNECT_TIMEOUT)
                    code, msg = smtp.connect(connect_target, port=port)
                    if code != 220:
                        self._log(email, f"Unexpected banner: {code} {_fmt(msg)}")
                        last_connect_error = f"banner {code} on port {port}"
                        try:
                            smtp.quit()
                        except Exception:
                            pass
                        continue  # try next port

                    self._log(email, f"Connected. Banner: {code} {_fmt(msg)}")
                    try:
                        smtp.sock.settimeout(self.timeout)
                    except Exception:
                        pass

                    self._log(email, "Sending EHLO...")
                    code, msg = _do_ehlo(smtp)
                    if code != 250:
                        self._log(email, f"EHLO failed: {code} {_fmt(msg)}")
                        last_connect_error = f"EHLO {code} on port {port}"
                        try:
                            smtp.quit()
                        except Exception:
                            pass
                        continue
                    self._log(email, f"EHLO OK: {code}")

                    # Strict STARTTLS first. If it fails (e.g. "certificate
                    # verify failed" because the local trust store lacks an
                    # intermediate CA), most security gateways — notably
                    # Microsoft 365 — immediately drop the connection, so a
                    # second starttls() on the same object can never work.
                    # Instead: reconnect from scratch and retry once with a
                    # permissive context (encrypted, but unvalidated).
                    self._log(email, "Attempting STARTTLS...")
                    tls_used, tls_version = _starttls(smtp, hostname=mx_host, verify=True)
                    if not tls_used:
                        strict_err = tls_version
                        if "CERTIFICATE_VERIFY_FAILED" in strict_err:
                            had_tls_cert_failure = True
                        self._log(email, f"STARTTLS failed (strict): {strict_err}")
                        if strict_err != "STARTTLS not supported":
                            try:
                                smtp.quit()
                            except Exception:
                                pass
                            try:
                                smtp = smtplib.SMTP(timeout=CONNECT_TIMEOUT)
                                code, msg = smtp.connect(connect_target, port=port)
                                if code == 220:
                                    code2, _msg2 = _do_ehlo(smtp)
                                    if code2 == 250:
                                        self._log(email, "Retrying STARTTLS with permissive TLS context...")
                                        tls_used, tls_version = _starttls(smtp, hostname=mx_host, verify=False)
                            except Exception as exc:
                                last_connect_error = f"reconnect failed on port {port}: {exc}"
                                self._log(email, f"Reconnect for permissive retry failed: {exc}")
                    if tls_used:
                        self._log(email, f"STARTTLS succeeded (TLS {tls_version})")
                        self._log(email, "Re-issuing EHLO after STARTTLS...")
                        code, msg = _do_ehlo(smtp)
                        if code != 250:
                            self._log(email, f"Post-STARTTLS EHLO failed: {code} {_fmt(msg)}")
                            last_connect_error = f"post-STARTTLS EHLO {code} on port {port}"
                            try:
                                smtp.quit()
                            except Exception:
                                pass
                            continue
                        self._log(email, f"Post-STARTTLS EHLO OK: {code}")
                    else:
                        # If STARTTLS failed AND the socket is dead (some servers
                        # hang up on TLS failure — e.g. Microsoft 365), do not
                        # try to continue unencrypted: subsequent MAIL FROM would
                        # raise SMTPServerDisconnected, and retrying submission
                        # ports (587/465) just wastes ~20s timing out.
                        socket_dead = not _sock_alive(smtp)
                        if socket_dead:
                            self._log(email, "Server closed connection after STARTTLS failure; skipping remaining ports.")
                            last_connect_error = f"STARTTLS failed (socket closed) on port {port}"
                            try:
                                smtp.quit()
                            except Exception:
                                pass
                            # Break out of the port loop — there is no point
                            # trying submission ports (587/465) for MX
                            # verification; they require auth and will time out.
                            break
                        self._log(email, "Continuing unencrypted.")

                # ── MAIL FROM ──
                self._log(email, f"MAIL FROM: <{self.sender}>...")
                code, msg = smtp.mail(self.sender)
                if code != 250:
                    self._log(email, f"MAIL FROM rejected: {code} {_fmt(msg)}")
                    try:
                        smtp.quit()
                    except Exception:
                        pass
                    return self._result(email, start, valid=False, step="mail_from",
                                        reason=f"MAIL FROM rejected: {code} {_fmt(msg)}",
                                        mx_host=mx_host, tls_used=tls_used,
                                        tls_version=tls_version,
                                        code=code, message=_fmt(msg))
                self._log(email, f"MAIL FROM accepted: {code}")

                # ── RCPT TO ──
                self._log(email, f"RCPT TO: <{email}>...")
                code, msg = smtp.rcpt(email)
                security_flags = analyze_server_response(_fmt(msg))
                self._log(email, f"RCPT TO response: {code} {_fmt(msg)}")

                try:
                    smtp.quit()
                except Exception:
                    pass

                valid = (code == 250)
                if valid:
                    self._log(email, "VALID")
                else:
                    self._log(email, f"INVALID -- {categorize_error(code)} ({code})")
                return self._result(
                    email, start,
                    valid=valid,
                    step="completed",
                    mx_host=mx_host,
                    tls_used=tls_used,
                    tls_version=tls_version,
                    code=code,
                    # BUGFIX: previously `str(msg).decode(...)` was called on a
                    # str, which raised AttributeError and caused every
                    # successful verification to fall through to port 587/465.
                    message=_fmt(msg),
                    error_category="" if valid else categorize_error(code),
                    security_flags=security_flags,
                    reason="" if valid else f"RCPT TO returned {code}",
                )

            except (socket.timeout, TimeoutError) as exc:
                last_connect_error = f"{type(exc).__name__} on port {port}"
                had_connect_timeout = True
                self._log(email, f"Port {port} failed ({type(exc).__name__}: {exc})")
                try:
                    if smtp:
                        smtp.quit()
                except Exception:
                    pass
                continue  # try next port

            except (SMTPServerDisconnected, SMTPResponseException, OSError) as exc:
                last_connect_error = f"{type(exc).__name__}: {exc}"
                self._log(email, f"Port {port} error: {type(exc).__name__}: {exc}")
                try:
                    if smtp:
                        smtp.quit()
                except Exception:
                    pass
                continue  # try next port

            except Exception as exc:
                last_connect_error = f"{type(exc).__name__}: {exc}"
                self._log(email, f"Port {port} error: {type(exc).__name__}: {exc}")
                try:
                    if smtp:
                        smtp.quit()
                except Exception:
                    pass
                continue

        # All ports exhausted
        tried = ", ".join(tried_ports) or "none"
        self._log(email, f"All ports failed for {mx_host}. Tried: {tried}")
        if had_connect_timeout:
            self._log(email, "NOTE: A connection timeout usually means your ISP or VPS provider restricts "
                             "outbound SMTP. Contact your provider to request port 25 unblocking, "
                             "or use --ports 587 465 to skip port 25.")
        if had_tls_cert_failure:
            self._log(email, "NOTE: TLS certificate verification failed against this server — its TLS chain "
                             "anchors to a root CA that was removed from the Mozilla/Ubuntu bundle "
                             "(June 2026 ca-certificates update; Microsoft is still rolling out the "
                             "replacement cert to EXO edges). A permissive-TLS retry was attempted. "
                             "For strict TLS: pass --ca-file with the issuer PEM, or re-add the root "
                             "+ intermediate to /usr/local/share/ca-certificates and run "
                             "'update-ca-certificates --fresh'.")
        return self._result(email, start, valid=False, step="all_ports_failed",
                            reason=f"All connection attempts failed for {mx_host}. Tried: {tried}. "
                                   f"Last error: {last_connect_error}",
                            mx_host=mx_host,
                            error_category="conn_error")

    # ---- helpers ------------------------------------------------------

    @staticmethod
    async def _resolve_ipv4(hostname: str) -> Optional[str]:
        """Resolve hostname to an IPv4 address. Returns None on failure."""
        try:
            loop = asyncio.get_running_loop()
            addrs = await loop.run_in_executor(
                None,
                lambda: socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM)
            )
            if addrs:
                return addrs[0][4][0]
        except Exception:
            pass
        return None

    def _result(self, email: str, start: float, **kwargs) -> VerifyResult:
        duration = int((time.monotonic() - start) * 1000)
        return VerifyResult(email=email, duration_ms=duration, **kwargs)


# ──────────────────────────── Batch Verification ───────────────────────

async def verify_batch(emails: List[str],
                       max_concurrent: int = MAX_CONCURRENT,
                       progress: bool = True,
                       verbose: bool = False,
                       port_strategy: Optional[list] = None,
                       sender: str = SENDER_EMAIL,
                       timeout: int = DEFAULT_TIMEOUT) -> List[VerifyResult]:
    """Verify a list of emails with bounded concurrency."""
    verifier = SMTPVerifier(sender=sender, timeout=timeout,
                            verbose=verbose, port_strategy=port_strategy)
    sem = asyncio.Semaphore(max_concurrent)
    results: List[VerifyResult] = [None] * len(emails)

    async def _verify_one(idx: int, email: str):
        async with sem:
            results[idx] = await verifier.verify(email)
        if progress:
            done = sum(1 for r in results if r is not None)
            print(f"  [{done}/{len(emails)}] {email} → {results[idx].valid}",
                  file=sys.stderr)

    tasks = [asyncio.create_task(_verify_one(i, e)) for i, e in enumerate(emails)]
    await asyncio.gather(*tasks)
    return results


# ──────────────────────────── CLI ──────────────────────────────────────

def _status_token(r: VerifyResult) -> str:
    """
    Collapse a VerifyResult into a single uppercase status token for the
    simple "email:status" text output.  Indeterminate outcomes get their
    own tokens instead of being mislabelled INVALID:

      VALID               RCPT TO accepted (250) — mailbox exists
      INVALID             RCPT TO definitively rejected (5xx)
      TEMP_ERROR          RCPT TO temporarily rejected (4xx) — retry later
      GREYLIST            greylisting detected — retry later
      MAIL_FROM_REJECTED  our MAIL FROM was refused — result indeterminate
      CONN_ERROR          no MX host / port reachable (includes timeouts)
      NO_MX               domain has no MX or A records
      INVALID_FORMAT      input is not a parseable email address
      UNKNOWN             unclassified failure
    """
    if r.valid:
        return "VALID"
    cat = (r.error_category or "").lower()
    if r.step == "parse":
        return "INVALID_FORMAT"
    if r.step == "mx_lookup":
        return "NO_MX"
    if r.step == "mail_from":
        return "MAIL_FROM_REJECTED"
    if cat == "grey_list":
        return "GREYLIST"
    if cat == "temp_error":
        return "TEMP_ERROR"
    if cat == "conn_error" or r.step in ("all_ports_failed", "mx_exhausted"):
        return "CONN_ERROR"
    if r.step == "completed":
        return "INVALID"          # definitive 5xx at RCPT TO
    return "UNKNOWN"


def _write_text(results: List[VerifyResult], fh) -> None:
    """Write one 'email:status' line per result, preserving input order."""
    for r in results:
        fh.write(f"{r.email}:{_status_token(r)}\n")


def _print_table(results: List[VerifyResult]):
    """Print a summary table to stdout."""
    print(f"\n{'Email':<40} {'Valid':<7} {'TLS':<5} {'Code':<6} {'Category':<12} {'Reason'}")
    print("─" * 110)
    for r in results:
        print(f"{r.email:<40} {str(r.valid):<7} {str(r.tls_used):<5} {str(r.code or '-'):<6} {r.error_category:<12} {r.reason}")

    total = len(results)
    valid = sum(1 for r in results if r.valid)
    tls_count = sum(1 for r in results if r.tls_used)
    avg_ms = sum(r.duration_ms for r in results) // max(total, 1)
    print(f"\nSummary: {valid}/{total} valid  |  TLS: {tls_count}/{total}  |  Avg: {avg_ms} ms")


def main():
    parser = argparse.ArgumentParser(
        description="SMTP Email Verifier with TLS support")
    parser.add_argument("emails", nargs="*", help="Email(s) to verify (optional if -f is used)")
    parser.add_argument("-f", "--file", help="File with one email per line")
    parser.add_argument("-j", "--json", action="store_true",
                        help="Output results as JSON")
    parser.add_argument("-o", "--output", help="Write JSON results to file")
    parser.add_argument("-T", "--text", metavar="FILE", default=None,
                        help="Write simple results to FILE as 'email:status' lines "
                             "('-' = stdout). Status tokens: VALID, INVALID, TEMP_ERROR, "
                             "GREYLIST, MAIL_FROM_REJECTED, CONN_ERROR, NO_MX, "
                             "INVALID_FORMAT, UNKNOWN")
    parser.add_argument("-c", "--concurrency", type=int, default=MAX_CONCURRENT,
                        help=f"Max concurrent verifications (default: {MAX_CONCURRENT})")
    parser.add_argument("-t", "--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help=f"SMTP timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("-s", "--sender", default=SENDER_EMAIL,
                        help=f"MAIL FROM address (default: {SENDER_EMAIL})")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show step-by-step SMTP handshake details")
    parser.add_argument("-p", "--ports", type=str, default=None,
                        help="Ports to try in order (default: 25 587 465). "
                             "Prefix with 's' for implicit SSL, e.g. '25 587 s465'")
    parser.add_argument("--ca-file", action="append", default=None, dest="ca_files",
                        metavar="PEM",
                        help="Extra CA PEM file for STRICT TLS verification — repeatable. "
                             "Use for servers that omit an intermediate CA from their "
                             "chain (e.g. some *.mail.protection.outlook.com edges)")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="Suppress progress output")
    args = parser.parse_args()

    if args.verbose and args.quiet:
        parser.error("-v/--verbose and -q/--quiet are mutually exclusive")

    # Register extra CA bundles for strict TLS contexts
    for ca in (args.ca_files or []):
        if not os.path.isfile(ca):
            parser.error(f"--ca-file not found: {ca}")
        EXTRA_CA_FILES.append(ca)

    # Parse --ports into port_strategy
    if args.ports:
        port_strategy = []
        for token in args.ports.split():
            use_ssl = token.startswith("s")
            port_str = token.lstrip("s")
            try:
                port = int(port_str)
            except ValueError:
                parser.error(f"invalid port specification: '{token}'")
            port_strategy.append((port, use_ssl))
    else:
        port_strategy = None  # use DEFAULT_PORT_STRATEGY

    # Collect emails
    if not args.emails and not args.file:
        parser.error("no emails provided — pass emails as arguments or use -f/--file")

    emails = list(args.emails)
    if args.file:
        try:
            with open(args.file) as fh:
                emails.extend(line.strip() for line in fh if line.strip() and "@" in line)
        except FileNotFoundError:
            parser.error(f"file not found: {args.file}")
    emails = list(dict.fromkeys(emails))  # deduplicate preserving order

    if not emails:
        parser.error("no valid emails found")

    print(f"Verifying {len(emails)} email(s) with TLS support "
          f"[script v{__version__}]...",
          file=sys.stderr)

    concurrency = 1 if args.verbose and args.concurrency > 1 else args.concurrency
    if args.verbose and args.concurrency > 1:
        print("  (verbose mode: concurrency set to 1 to keep output readable)",
              file=sys.stderr)

    results = asyncio.run(verify_batch(
        emails,
        max_concurrent=concurrency,
        progress=not args.quiet,
        verbose=args.verbose,
        port_strategy=port_strategy,
        sender=args.sender,
        timeout=args.timeout,
    ))

    if args.text:
        if args.text == "-":
            _write_text(results, sys.stdout)
        else:
            with open(args.text, "w", encoding="utf-8") as fh:
                _write_text(results, fh)
            print(f"\nText results written to {args.text}", file=sys.stderr)

    if args.json or args.output:
        payload = [asdict(r) for r in results]
        if args.output:
            with open(args.output, "w") as fh:
                json.dump(payload, fh, indent=2)
            print(f"\nJSON written to {args.output}", file=sys.stderr)
        else:
            print(json.dumps(payload, indent=2))
    else:
        _print_table(results)


if __name__ == "__main__":
    main()