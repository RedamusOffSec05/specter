"""
AI analysis engine — uses OpenAI GPT-4o to interpret scan results,
suggest attack vectors, and generate a professional report.
"""

import json
from openai import OpenAI

from config import OPENAI_API_KEY, OPENAI_MODEL


def _client() -> OpenAI:
    if not OPENAI_API_KEY:
        raise EnvironmentError(
            "OPENAI_API_KEY not set. Export it before running:\n"
            "  $env:OPENAI_API_KEY = 'sk-...'"
        )
    return OpenAI(api_key=OPENAI_API_KEY)


SYSTEM_PROMPT = """You are an expert web penetration tester and security analyst.
You receive structured JSON results from automated scans and produce:
1. A clear, prioritised list of vulnerabilities with CVSS-like severity.
2. Concrete exploitation steps or proof-of-concept notes (for authorised testing).
3. Remediation recommendations.
4. An executive summary paragraph.

Be precise, technical, and actionable. Assume the engagement is authorised.
Format output as valid JSON with the keys: executive_summary, vulnerabilities,
attack_vectors, remediation_plan."""


# ── Recon analysis ────────────────────────────────────────────────────────────

def analyze_recon(recon_data: dict) -> dict:
    """Feed recon results to the AI and get an enriched analysis."""
    client = _client()
    prompt = (
        "Analyse the following web reconnaissance data and identify security concerns, "
        "interesting attack surface, and technology-specific risks.\n\n"
        f"```json\n{json.dumps(recon_data, indent=2)}\n```"
    )
    response = client.chat.completions.create(
        model=OPENAI_MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": prompt},
        ],
        response_format={"type": "json_object"},
        temperature=0.3,
    )
    return json.loads(response.choices[0].message.content)


# ── Vulnerability analysis ───────────────────────────────────────────────────

def analyze_vulnerabilities(scan_data: dict) -> dict:
    """Deep-dive AI analysis on scanner findings."""
    client = _client()
    prompt = (
        "Analyse these web vulnerability scan findings. For each finding provide "
        "exploitation context, impact assessment, and fix recommendation. "
        "If no findings exist, note that the automated scan found nothing and suggest "
        "manual testing areas.\n\n"
        f"```json\n{json.dumps(scan_data, indent=2)}\n```"
    )
    response = client.chat.completions.create(
        model=OPENAI_MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": prompt},
        ],
        response_format={"type": "json_object"},
        temperature=0.2,
    )
    return json.loads(response.choices[0].message.content)


# ── Fuzzer analysis ──────────────────────────────────────────────────────────

def analyze_fuzzing(fuzz_data: dict) -> dict:
    """Interpret discovered paths for security implications."""
    client = _client()
    prompt = (
        "Review these discovered directories and files from a web fuzzing exercise. "
        "Highlight any paths that represent security risks (exposed configs, admin panels, "
        "backup files, debug endpoints, API docs, etc.) and suggest follow-up tests.\n\n"
        f"```json\n{json.dumps(fuzz_data, indent=2)}\n```"
    )
    response = client.chat.completions.create(
        model=OPENAI_MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": prompt},
        ],
        response_format={"type": "json_object"},
        temperature=0.2,
    )
    return json.loads(response.choices[0].message.content)


# ── Full consolidated report ─────────────────────────────────────────────────

def generate_final_report(
    target: str,
    recon_analysis:  dict,
    vuln_analysis:   dict,
    fuzz_analysis:   dict,
) -> dict:
    """Combine all phase analyses into a unified pentest report."""
    client = _client()
    combined = {
        "target":          target,
        "recon_analysis":  recon_analysis,
        "vuln_analysis":   vuln_analysis,
        "fuzz_analysis":   fuzz_analysis,
    }
    prompt = (
        "You have completed a full automated web pentest. Below are the AI-enriched results "
        "from each phase (recon, vulnerability scan, fuzzing). "
        "Produce a FINAL consolidated pentest report with:\n"
        "- executive_summary: 2-3 paragraph non-technical overview\n"
        "- risk_rating: overall score (Critical / High / Medium / Low / Informational)\n"
        "- top_findings: ordered list of the most critical issues\n"
        "- attack_chains: any chained exploits or combined attack paths you see\n"
        "- quick_wins: easiest fixes the developer should apply first\n"
        "- full_remediation: comprehensive remediation per finding\n"
        "- further_testing: manual tests the automated scan cannot cover\n\n"
        f"```json\n{json.dumps(combined, indent=2)}\n```"
    )
    response = client.chat.completions.create(
        model=OPENAI_MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": prompt},
        ],
        response_format={"type": "json_object"},
        temperature=0.25,
    )
    return json.loads(response.choices[0].message.content)


# ── Interactive AI chat ──────────────────────────────────────────────────────

def interactive_chat(context: dict) -> None:
    """
    Drop into an interactive session with the AI, with full scan context loaded.
    Type 'exit' or 'quit' to leave.
    """
    client = _client()
    history = [
        {
            "role": "system",
            "content": (
                SYSTEM_PROMPT
                + "\n\nYou have the following scan context available:\n"
                + f"```json\n{json.dumps(context, indent=2)}\n```"
            ),
        }
    ]
    print("\n[AI] Interactive mode - ask anything about the scan results. (exit to quit)\n")

    while True:
        try:
            user_input = input("You: ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if user_input.lower() in ("exit", "quit", "q"):
            break
        if not user_input:
            continue

        history.append({"role": "user", "content": user_input})
        response = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=history,
            temperature=0.3,
        )
        reply = response.choices[0].message.content
        history.append({"role": "assistant", "content": reply})
        print(f"\nAI: {reply}\n")
