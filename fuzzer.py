"""
Directory & endpoint fuzzer.
"""

import concurrent.futures
from urllib.parse import urljoin

import requests

from config import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, DIR_WORDLIST


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = DEFAULT_USER_AGENT
    return s


# ── Core probe ───────────────────────────────────────────────────────────────

def _probe(sess: requests.Session, base_url: str, path: str) -> dict | None:
    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
    try:
        r = sess.get(url, timeout=DEFAULT_TIMEOUT, verify=False, allow_redirects=False)
        if r.status_code not in (404, 400):
            return {
                "path":          path,
                "url":           url,
                "status":        r.status_code,
                "content_length": len(r.content),
            }
    except requests.RequestException:
        pass
    return None


# ── Fuzzer ───────────────────────────────────────────────────────────────────

def run_fuzzer(
    base_url: str,
    wordlist: list[str] | None = None,
    threads: int = 20,
    extensions: list[str] | None = None,
) -> dict:
    """
    Fuzz directories and files against `base_url`.

    Args:
        base_url:   Root URL to fuzz (e.g. https://target.com).
        wordlist:   Custom list of paths; defaults to built-in DIR_WORDLIST.
        threads:    Worker threads.
        extensions: Additional file extensions to probe (e.g. [".bak", ".old"]).
    """
    words = list(wordlist or DIR_WORDLIST)

    # expand with extensions
    if extensions:
        expanded = []
        for w in words:
            expanded.append(w)
            for ext in extensions:
                expanded.append(w + ext)
        words = expanded

    print(f"[FUZZ] Probing {len(words)} paths against {base_url} ...")

    sess     = _session()
    found    = []
    sensitive = []

    SENSITIVE_KEYWORDS = [
        ".env", ".git", "backup", "config", "debug",
        "admin", "phpinfo", "actuator", "swagger", "graphql",
    ]

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(_probe, sess, base_url, w): w for w in words}
        for f in concurrent.futures.as_completed(futures):
            result = f.result()
            if result:
                found.append(result)
                path_lower = result["path"].lower()
                if any(k in path_lower for k in SENSITIVE_KEYWORDS):
                    sensitive.append(result)

    found.sort(key=lambda x: x["status"])

    return {
        "target":    base_url,
        "total":     len(words),
        "found":     found,
        "sensitive": sensitive,
        "summary": {
            "probed":    len(words),
            "found":     len(found),
            "sensitive": len(sensitive),
        },
    }
