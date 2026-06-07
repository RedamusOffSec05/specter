"""
Vulnerability scanner — XSS, SQLi, open redirect, SSRF, IDOR probes.
"""

import concurrent.futures
import time
from urllib.parse import urlencode, urljoin, urlparse, parse_qs, urlencode as _encode

import requests

from config import (
    DEFAULT_TIMEOUT, DEFAULT_USER_AGENT,
    XSS_PAYLOADS, SQLI_PAYLOADS, SQLI_ERRORS,
    REDIRECT_PARAMS, REDIRECT_PAYLOADS,
    SSRF_PARAMS, SSRF_PAYLOADS,
)


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = DEFAULT_USER_AGENT
    return s


# ── Parameter extractor ──────────────────────────────────────────────────────

def _inject_param(base_url: str, param: str, value: str) -> str:
    """Return URL with `param` replaced/added to `value`."""
    parsed = urlparse(base_url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [value]
    new_query = _encode(qs, doseq=True)
    return parsed._replace(query=new_query).geturl()


def extract_params(url: str) -> list[str]:
    return list(parse_qs(urlparse(url).query).keys())


# ── XSS ─────────────────────────────────────────────────────────────────────

def test_xss(url: str, params: list[str] | None = None) -> list[dict]:
    findings = []
    params = params or extract_params(url)
    if not params:
        return findings

    sess = _session()
    for param in params:
        for payload in XSS_PAYLOADS:
            test_url = _inject_param(url, param, payload)
            try:
                r = sess.get(test_url, timeout=DEFAULT_TIMEOUT, verify=False)
                if payload in r.text:
                    findings.append({
                        "type":    "XSS",
                        "param":   param,
                        "payload": payload,
                        "url":     test_url,
                        "severity": "High",
                    })
                    break  # one confirmed finding per param is enough
            except requests.RequestException:
                continue

    return findings


# ── SQL Injection ────────────────────────────────────────────────────────────

def test_sqli(url: str, params: list[str] | None = None) -> list[dict]:
    findings = []
    params = params or extract_params(url)
    if not params:
        return findings

    sess = _session()
    for param in params:
        for payload in SQLI_PAYLOADS:
            test_url = _inject_param(url, param, payload)
            try:
                t0 = time.time()
                r  = sess.get(test_url, timeout=DEFAULT_TIMEOUT + 5, verify=False)
                elapsed = time.time() - t0
                body = r.text.lower()

                # error-based
                error_match = next((e for e in SQLI_ERRORS if e in body), None)
                if error_match:
                    findings.append({
                        "type":      "SQLi (Error-based)",
                        "param":     param,
                        "payload":   payload,
                        "url":       test_url,
                        "evidence":  error_match,
                        "severity":  "Critical",
                    })
                    break

                # time-based (SLEEP / WAITFOR)
                if "sleep" in payload.lower() or "waitfor" in payload.lower():
                    if elapsed >= 2.5:
                        findings.append({
                            "type":     "SQLi (Time-based blind)",
                            "param":    param,
                            "payload":  payload,
                            "url":      test_url,
                            "evidence": f"Response delay: {elapsed:.2f}s",
                            "severity": "Critical",
                        })
                        break

            except requests.RequestException:
                continue

    return findings


# ── Open Redirect ────────────────────────────────────────────────────────────

def test_open_redirect(url: str, params: list[str] | None = None) -> list[dict]:
    findings = []
    all_params = (params or extract_params(url)) + REDIRECT_PARAMS

    sess = _session()
    sess.max_redirects = 0

    for param in all_params:
        for payload in REDIRECT_PAYLOADS:
            test_url = _inject_param(url, param, payload)
            try:
                r = sess.get(test_url, timeout=DEFAULT_TIMEOUT, verify=False, allow_redirects=False)
                if r.status_code in (301, 302, 303, 307, 308):
                    location = r.headers.get("Location", "")
                    if "evil.com" in location or location.startswith("//"):
                        findings.append({
                            "type":     "Open Redirect",
                            "param":    param,
                            "payload":  payload,
                            "url":      test_url,
                            "location": location,
                            "severity": "Medium",
                        })
                        break
            except requests.RequestException:
                continue

    return findings


# ── SSRF ─────────────────────────────────────────────────────────────────────

def test_ssrf(url: str, params: list[str] | None = None) -> list[dict]:
    """
    Probe for SSRF by injecting internal/metadata URLs.
    Real SSRF detection requires an out-of-band callback (e.g. Burp Collaborator).
    This detects cases where the server reflects content or takes longer to respond.
    """
    findings = []
    all_params = (params or extract_params(url)) + SSRF_PARAMS

    sess = _session()

    for param in all_params:
        for payload in SSRF_PAYLOADS:
            test_url = _inject_param(url, param, payload)
            try:
                t0 = time.time()
                r  = sess.get(test_url, timeout=DEFAULT_TIMEOUT, verify=False)
                elapsed = time.time() - t0

                # Heuristic: AWS metadata returned
                if "ami-id" in r.text or "instance-id" in r.text:
                    findings.append({
                        "type":     "SSRF (Confirmed — metadata exposed)",
                        "param":    param,
                        "payload":  payload,
                        "url":      test_url,
                        "severity": "Critical",
                    })
                    break

                # Heuristic: delay to internal host
                if elapsed >= 3 and "169.254" in payload:
                    findings.append({
                        "type":     "SSRF (Possible — delayed response to internal addr)",
                        "param":    param,
                        "payload":  payload,
                        "url":      test_url,
                        "severity": "High",
                    })

            except requests.RequestException:
                continue

    return findings


# ── IDOR ─────────────────────────────────────────────────────────────────────

def test_idor(url: str) -> list[dict]:
    """
    Test numeric ID parameters for IDOR by incrementing/decrementing values.
    """
    findings = []
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    sess = _session()

    # target only params that look like IDs
    id_params = [p for p in qs if any(k in p.lower() for k in ("id", "user", "uid", "account", "order", "item"))]

    for param in id_params:
        original_val = qs[param][0]
        if not original_val.isdigit():
            continue

        base_id = int(original_val)
        try:
            r_orig = sess.get(url, timeout=DEFAULT_TIMEOUT, verify=False)
            orig_len = len(r_orig.text)
        except requests.RequestException:
            continue

        for delta in (-1, 1, base_id + 100):
            probe_url = _inject_param(url, param, str(delta))
            try:
                r = sess.get(probe_url, timeout=DEFAULT_TIMEOUT, verify=False)
                if r.status_code == 200 and abs(len(r.text) - orig_len) < orig_len * 0.5:
                    # similar page → likely accessing another record
                    findings.append({
                        "type":     "IDOR (Potential)",
                        "param":    param,
                        "original": original_val,
                        "tested":   str(delta),
                        "url":      probe_url,
                        "severity": "High",
                        "note":     "Manual verification required",
                    })
                    break
            except requests.RequestException:
                continue

    return findings


# ── Orchestrate full scan ─────────────────────────────────────────────────────

def run_scan(target_url: str, extra_params: list[str] | None = None) -> dict:
    params = extra_params or extract_params(target_url)
    print(f"[SCAN] Parameters detected: {params or '(none in URL)'}")

    print("[SCAN] Testing XSS ...")
    xss = test_xss(target_url, params)

    print("[SCAN] Testing SQL Injection ...")
    sqli = test_sqli(target_url, params)

    print("[SCAN] Testing Open Redirect ...")
    redir = test_open_redirect(target_url, params)

    print("[SCAN] Testing SSRF ...")
    ssrf = test_ssrf(target_url, params)

    print("[SCAN] Testing IDOR ...")
    idor = test_idor(target_url)

    findings = xss + sqli + redir + ssrf + idor
    return {
        "target":   target_url,
        "params":   params,
        "findings": findings,
        "summary": {
            "XSS":           len(xss),
            "SQLi":          len(sqli),
            "Open Redirect": len(redir),
            "SSRF":          len(ssrf),
            "IDOR":          len(idor),
            "total":         len(findings),
        },
    }
