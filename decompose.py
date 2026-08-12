"""decompose.py — Fixed vs adaptive decomposition (Exercise 2)."""

from __future__ import annotations

import json

import anthropic

from env_loader import load_env

load_env()
client = anthropic.Anthropic()
HAIKU = "claude-haiku-4-5-20251001"

OVERNIGHT_FEED = """
2027-03-14 overnight intel:
- CVE-2027-8811 remote RCE in nginx modules actively exploited
- Hash sha256:9f86d081884c7d659a2feaa0c55ad015 seen in phishing kit
- Domain update-nordvpn-secure[.]com distributing credential stealer
- IP 203.0.113.44 scanning NorthGate VPN concentrators
- C2 domain mirror.trade-relay[.]net resolving to 198.51.100.88
"""

ASSET_INVENTORY = """
NorthGate assets:
- vpn-edge-01 / 10.10.1.5 (VPN concentrator)
- trading-prod-01, trading-prod-02
- nginx reverse proxies on dmz-web-01..03
- market-data-relay-01 (Reuters / Bloomberg feeds)
"""

TRIAGE_BRANCHES = {
    "phishing": (
        "You are a phishing-response analyst. Outline containment (mailbox search, "
        "credential resets), evidence collection, and escalation criteria."
    ),
    "malware": (
        "You are a malware-response analyst. Outline host isolation, sample "
        "capture, IOC enrichment, and escalation criteria."
    ),
    "lateral_movement": (
        "You are a lateral-movement hunter. Outline account lockouts, east-west "
        "traffic review, and escalation criteria."
    ),
    "data_exfiltration": (
        "You are a data-exfiltration analyst. Outline egress blocking, DLP review, "
        "legal-hold steps, and escalation criteria."
    ),
    "brute_force": (
        "You are an identity-attack analyst. Outline lockouts, MFA enforcement, "
        "source blocking, and escalation criteria."
    ),
    "false_positive": (
        "You are a triage analyst closing a false positive. Document why it is "
        "benign and any tuning recommendations."
    ),
}


def ask_claude(
    system: str,
    user: str,
    max_tokens: int = 1024,
    model: str = HAIKU,
) -> str:
    response = client.messages.create(
        model=model,
        max_tokens=max_tokens,
        system=system,
        messages=[{"role": "user", "content": user}],
    )
    return response.content[0].text.strip()


def run_fixed_intel_digest(overnight_feed: str, asset_inventory: str) -> dict:
    iocs_raw = ask_claude(
        system=(
            "Extract every indicator of compromise as a JSON list of "
            "{type, value, context} objects where type is one of "
            "ip/hash/domain/cve. Return ONLY the JSON array."
        ),
        user=overnight_feed,
        max_tokens=1024,
    )
    try:
        iocs = json.loads(iocs_raw)
    except json.JSONDecodeError:
        iocs = iocs_raw

    matches = ask_claude(
        system=(
            "You enrich threat intel against a corporate asset inventory. "
            "List every IoC that matches something NorthGate owns or uses. "
            "One bullet per match."
        ),
        user=f"IoCs:\n{iocs_raw}\n\nAsset inventory:\n{asset_inventory}",
    )

    exec_brief = ask_claude(
        system=(
            "Write a three-bullet executive brief for the SOC manager's 08:00 "
            "standup. Each bullet must name the asset and the recommended next action."
        ),
        user=f"IoCs:\n{iocs_raw}\n\nMatches:\n{matches}",
    )
    return {"iocs": iocs, "matches": matches, "exec_brief": exec_brief}


def classify_alert(alert_text: str) -> str:
    label = (
        ask_claude(
            system=(
                "Classify the alert into EXACTLY one label: phishing, malware, "
                "lateral_movement, data_exfiltration, brute_force, false_positive. "
                "Reply with ONLY the label."
            ),
            user=alert_text,
            max_tokens=32,
        )
        .lower()
        .strip()
        .strip("`\"'")
    )
    if label not in TRIAGE_BRANCHES:
        return "false_positive"
    return label


def run_adaptive_triage(alert_text: str) -> dict:
    branch = classify_alert(alert_text)
    answer = ask_claude(system=TRIAGE_BRANCHES[branch], user=alert_text)
    return {"branch": branch, "answer": answer}


if __name__ == "__main__":
    print("=" * 64)
    print("[FIXED] Morning threat-intel digest")
    print("=" * 64)
    digest = run_fixed_intel_digest(OVERNIGHT_FEED, ASSET_INVENTORY)
    print(json.dumps(digest, indent=2)[:2000])

    alerts = [
        (
            "NG-2027-1142",
            "Alert NG-2027-1142: 2.4 GB uploaded from finance-ws-12 to "
            "mirror.trade-relay.net at 02:47. DLP flagged spreadsheet export.",
        ),
        (
            "PHISH-01",
            "User reported email 'Wire transfer update' with link to "
            "update-nordvpn-secure.com asking for SSO password reset.",
        ),
        (
            "BRUTE-01",
            "Auth gateway: 12,000 failed logins for service account svc-batch "
            "from 203.0.113.44 in 8 minutes (password spray).",
        ),
    ]
    print("\n" + "=" * 64)
    print("[ADAPTIVE] Live alert triage")
    print("=" * 64)
    for name, text in alerts:
        result = run_adaptive_triage(text)
        print(f"\n[{name}] branch={result['branch']}")
        print(result["answer"][:500])
