"""tool_hooks.py — PostToolUse hook engine (Exercise 1).

Pure Python. No API key required.
"""

from __future__ import annotations

import ipaddress
from typing import Callable


PROTECTED_HOSTS = [
    "trading-prod-01",
    "trading-prod-02",
    "market-data-relay-01",
    "exec-laptop-ceo",
    "exec-laptop-cfo",
]

PROTECTED_IPS = [
    "198.51.100.10",  # Reuters market-data
    "198.51.100.11",  # Bloomberg terminal
    "192.0.2.55",  # prime-broker API
    "192.0.2.56",  # clearing-house webhook
]

EXEC_USERNAMES = {"ceo", "cfo", "ciso"}


def logging_hook(tool_name: str, tool_input: dict) -> tuple[bool, str]:
    keys = sorted(tool_input.keys()) if isinstance(tool_input, dict) else []
    print(f"  [log] tool={tool_name} keys={keys}")
    return True, ""


def arg_validation_hook(tool_name: str, tool_input: dict) -> tuple[bool, str]:
    if tool_name == "block_ip":
        ip = (tool_input or {}).get("ip")
        if not ip:
            return False, "arg_validation: block_ip requires 'ip'"
        try:
            ipaddress.IPv4Address(ip)
        except Exception:
            return False, f"arg_validation: invalid IPv4 address {ip!r}"
    elif tool_name == "quarantine_host":
        if not (tool_input or {}).get("hostname"):
            return False, "arg_validation: quarantine_host requires 'hostname'"
    elif tool_name == "disable_user":
        if not (tool_input or {}).get("username"):
            return False, "arg_validation: disable_user requires 'username'"
    return True, ""


def protected_asset_hook(tool_name: str, tool_input: dict) -> tuple[bool, str]:
    tool_input = tool_input or {}
    if tool_name == "quarantine_host":
        host = str(tool_input.get("hostname", ""))
        for protected in PROTECTED_HOSTS:
            if protected in host:
                return False, (
                    f"protected_asset: hostname {host!r} matches protected host "
                    f"{protected!r} — quarantine denied without dual approval"
                )
    if tool_name == "block_ip":
        ip = str(tool_input.get("ip", ""))
        if ip in PROTECTED_IPS:
            return False, (
                f"protected_asset: IP {ip!r} is on the protected market-data/"
                "broker allow-list — firewall deny blocked"
            )
    if tool_name == "disable_user":
        username = str(tool_input.get("username", "")).lower()
        if username in EXEC_USERNAMES or username.endswith("@northgate-exec"):
            return False, (
                f"protected_asset: user {username!r} is an executive account — "
                "disable requires dual approval"
            )
    return True, ""


DEFAULT_HOOKS = [logging_hook, arg_validation_hook, protected_asset_hook]


def run_tool(
    tool_name: str,
    tool_input: dict,
    tool_fn: Callable,
    hooks: list,
    audit_log: list,
) -> str:
    for hook in hooks:
        allowed, reason = hook(tool_name, tool_input)
        if not allowed:
            audit_log.append(
                {
                    "tool": tool_name,
                    "input": tool_input,
                    "status": "BLOCKED",
                    "reason": reason,
                }
            )
            print(f"  [BLOCKED] {tool_name}: {reason}")
            return f"BLOCKED by policy: {reason}"

    result = tool_fn(tool_input)
    audit_log.append(
        {
            "tool": tool_name,
            "input": tool_input,
            "status": "allowed",
            "reason": "",
        }
    )
    return result


def print_audit_log(audit_log: list) -> None:
    print("\n=== AUDIT LOG (SOX / SOC2) ===")
    for i, entry in enumerate(audit_log, 1):
        print(
            f"{i:02d}. [{entry['status']}] {entry['tool']} "
            f"input={entry['input']} reason={entry['reason']!r}"
        )


def _sim_block_ip(tool_input: dict) -> str:
    return f"[FW] IP {tool_input.get('ip')} added to deny-list (simulated)"


def _sim_quarantine(tool_input: dict) -> str:
    return f"[EDR] Host {tool_input.get('hostname')} isolated from network (simulated)"


def _sim_disable(tool_input: dict) -> str:
    return f"[IAM] User {tool_input.get('username')} disabled (simulated)"


def _sim_siem(tool_input: dict) -> str:
    return f"[SIEM] Query executed: {tool_input.get('query')!r} (simulated)"


DEMO_TOOLS = {
    "block_ip": _sim_block_ip,
    "quarantine_host": _sim_quarantine,
    "disable_user": _sim_disable,
    "query_siem": _sim_siem,
}


if __name__ == "__main__":
    audit: list = []
    attempts = [
        ("quarantine_host", {"hostname": "analyst-laptop-42"}),
        ("quarantine_host", {"hostname": "trading-prod-01"}),
        ("block_ip", {"ip": "203.0.113.77"}),
        ("block_ip", {"ip": "not-an-ip"}),
        ("block_ip", {"ip": "198.51.100.10"}),
        ("disable_user", {"username": ""}),
        ("disable_user", {"username": "ceo"}),
        ("query_siem", {"query": "alert.id:NG-2027-1142"}),
    ]
    for name, inp in attempts:
        print(f"\n>> attempting {name}({inp})")
        print("   result:", run_tool(name, inp, DEMO_TOOLS[name], DEFAULT_HOOKS, audit))
    print_audit_log(audit)
