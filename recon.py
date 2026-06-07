"""
Reconnaissance module — headers, tech stack, subdomains, ports.
"""

import socket
import concurrent.futures
import re
from urllib.parse import urlparse

import requests

from config import (
    DEFAULT_TIMEOUT, DEFAULT_USER_AGENT,
    SECURITY_HEADERS, TECH_SIGNATURES,
)


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = DEFAULT_USER_AGENT
    return s


# ── Header analysis ──────────────────────────────────────────────────────────

def analyze_headers(url: str) -> dict:
    """Fetch the target and extract security-relevant header information."""
    result = {
        "url": url,
        "status_code": None,
        "server": None,
        "missing_security_headers": [],
        "present_security_headers": {},
        "cookies": [],
        "raw_headers": {},
    }

    try:
        r = _session().get(url, timeout=DEFAULT_TIMEOUT, verify=False, allow_redirects=True)
        result["status_code"] = r.status_code
        result["server"] = r.headers.get("Server", "unknown")
        result["raw_headers"] = dict(r.headers)

        for hdr in SECURITY_HEADERS:
            if hdr in r.headers:
                result["present_security_headers"][hdr] = r.headers[hdr]
            else:
                result["missing_security_headers"].append(hdr)

        for cookie in r.cookies:
            flags = []
            if not cookie.secure:
                flags.append("missing-Secure")
            if "httponly" not in str(cookie.__dict__).lower():
                flags.append("missing-HttpOnly")
            result["cookies"].append({"name": cookie.name, "issues": flags})

    except requests.RequestException as e:
        result["error"] = str(e)

    return result


# ── Tech fingerprinting ──────────────────────────────────────────────────────

def fingerprint_tech(url: str) -> list[str]:
    """Return a list of detected technologies."""
    detected = []
    try:
        r = _session().get(url, timeout=DEFAULT_TIMEOUT, verify=False, allow_redirects=True)
        body    = r.text.lower()
        headers = " ".join(f"{k}: {v}" for k, v in r.headers.items()).lower()
        combined = body + headers

        for tech, sigs in TECH_SIGNATURES.items():
            if any(sig.lower() in combined for sig in sigs):
                detected.append(tech)

    except requests.RequestException:
        pass

    return detected


# ── Subdomain enumeration (DNS brute-force) ──────────────────────────────────

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
    "blog", "shop", "store", "app", "mobile", "m", "portal",
    "dashboard", "vpn", "remote", "cdn", "static", "assets",
    "beta", "demo", "docs", "support", "help", "status", "monitor",
    "auth", "login", "sso", "gateway", "backend", "internal",
    "jenkins", "gitlab", "jira", "confluence", "kibana", "grafana",
    "db", "database", "mysql", "redis", "mongo", "elastic",
    "s3", "files", "upload", "media", "images",
]


def _resolve(subdomain: str, domain: str) -> dict | None:
    host = f"{subdomain}.{domain}"
    try:
        ip = socket.gethostbyname(host)
        return {"subdomain": host, "ip": ip}
    except socket.gaierror:
        return None


def enumerate_subdomains(domain: str, threads: int = 30) -> list[dict]:
    """Brute-force common subdomains via DNS resolution."""
    # strip protocol if given
    domain = re.sub(r"^https?://", "", domain).split("/")[0]

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(_resolve, sub, domain): sub for sub in COMMON_SUBDOMAINS}
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            if r:
                results.append(r)

    return sorted(results, key=lambda x: x["subdomain"])


# ── Port scanning ────────────────────────────────────────────────────────────

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt", 27017: "MongoDB", 9200: "Elasticsearch",
    9300: "Elasticsearch-Transport", 5601: "Kibana",
    3000: "Node/Express", 4000: "Dev-Server", 5000: "Flask/Dev",
    8000: "Django/Dev", 9000: "PHP-FPM",
}


def _check_port(host: str, port: int, service: str, timeout: float = 1.0) -> dict | None:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"port": port, "service": service, "state": "open"}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def scan_ports(host: str, threads: int = 50) -> list[dict]:
    """Scan common ports against the target host."""
    host = re.sub(r"^https?://", "", host).split("/")[0]
    open_ports = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {
            pool.submit(_check_port, host, port, svc): port
            for port, svc in COMMON_PORTS.items()
        }
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            if r:
                open_ports.append(r)

    return sorted(open_ports, key=lambda x: x["port"])


# ── Robots.txt & sitemap ─────────────────────────────────────────────────────

def fetch_robots(base_url: str) -> dict:
    """Download robots.txt and extract disallowed paths."""
    result = {"paths": [], "raw": ""}
    url = base_url.rstrip("/") + "/robots.txt"
    try:
        r = _session().get(url, timeout=DEFAULT_TIMEOUT, verify=False)
        if r.status_code == 200:
            result["raw"] = r.text
            result["paths"] = re.findall(r"(?:Disallow|Allow):\s*(.+)", r.text)
    except requests.RequestException:
        pass
    return result


# ── Orchestrate full recon ────────────────────────────────────────────────────

def run_recon(target_url: str) -> dict:
    parsed = urlparse(target_url)
    domain = parsed.netloc or parsed.path

    print(f"[RECON] Analyzing headers for {target_url} ...")
    headers = analyze_headers(target_url)

    print(f"[RECON] Fingerprinting technologies ...")
    tech = fingerprint_tech(target_url)

    print(f"[RECON] Scanning ports on {domain} ...")
    ports = scan_ports(domain)

    print(f"[RECON] Fetching robots.txt ...")
    robots = fetch_robots(target_url)

    print(f"[RECON] Enumerating subdomains for {domain} ...")
    subdomains = enumerate_subdomains(domain)

    return {
        "target":     target_url,
        "headers":    headers,
        "tech_stack": tech,
        "open_ports": ports,
        "robots":     robots,
        "subdomains": subdomains,
    }
