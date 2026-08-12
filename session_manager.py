"""session_manager.py — Resume / fork / summarize session primitives (Exercise 3)."""

from __future__ import annotations

import json
import os
import uuid

import anthropic

from env_loader import load_env

load_env()
client = anthropic.Anthropic()
HAIKU = "claude-haiku-4-5-20251001"

SESSIONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sessions")


def new_session() -> dict:
    return {
        "id": uuid.uuid4().hex[:6],
        "parent_id": None,
        "messages": [],
        "summary": "",
    }


def add_user(session: dict, text: str) -> None:
    session["messages"].append({"role": "user", "content": text})


def add_assistant(session: dict, text: str) -> None:
    session["messages"].append({"role": "assistant", "content": text})


def save_session(session: dict) -> str:
    os.makedirs(SESSIONS_DIR, exist_ok=True)
    path = os.path.join(SESSIONS_DIR, f"{session['id']}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(session, f, indent=2)
    print(f"Saved session {session['id']} ({len(session['messages'])} messages) -> {path}")
    return path


def resume_session(session_id: str) -> dict:
    path = os.path.join(SESSIONS_DIR, f"{session_id}.json")
    if not os.path.exists(path):
        raise FileNotFoundError(f"No session file for id={session_id!r} at {path}")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def fork_session(parent: dict) -> dict:
    child = new_session()
    child["parent_id"] = parent["id"]
    child["messages"] = list(parent["messages"])  # copy, do not alias
    child["summary"] = parent.get("summary", "")
    return child


def summarize_session(session: dict, keep_recent: int = 2) -> None:
    messages = session["messages"]
    if len(messages) <= keep_recent:
        session["summary"] = session.get("summary", "")
        return

    older = messages[:-keep_recent]
    recent = messages[-keep_recent:]
    transcript = "\n".join(f"{m['role'].upper()}: {m['content']}" for m in older)

    digest = (
        client.messages.create(
            model=HAIKU,
            max_tokens=1024,
            system=(
                "Summarize the investigation transcript into exactly these sections:\n"
                "DECISIONS:\nFACTS:\nOPEN:\n"
                "Never drop concrete values (IPs, hostnames, usernames, hashes, alert IDs, "
                "legal-hold IDs)."
            ),
            messages=[{"role": "user", "content": transcript}],
        )
        .content[0]
        .text.strip()
    )

    session["summary"] = digest
    session["messages"] = recent
    print("\n[SUMMARY DIGEST]\n", digest)


if __name__ == "__main__":
    print("=== Demo 1: Save & Resume ===")
    s = new_session()
    add_user(
        s,
        "02:47 EST Sarah Chen Tier-1: Opening alert NG-2027-1142 — 2.4GB egress "
        "from finance-ws-12 to 198.51.100.88.",
    )
    add_assistant(
        s,
        "SIEM shows badge swipe for j.patel at 02:31 on floor 14. Leading hypotheses: "
        "insider threat vs external APT using stolen creds.",
    )
    sid = s["id"]
    save_session(s)
    del s

    resumed = resume_session(sid)
    print(f"Resumed by Mike Torres: {len(resumed['messages'])} messages, id={resumed['id']}")

    print("\n=== Demo 2: Fork ===")
    branch_a = fork_session(resumed)
    branch_b = fork_session(resumed)
    add_user(branch_a, "Hypothesis A: check HR for recent departure of j.patel.")
    add_assistant(branch_a, "HR: j.patel resignation effective 2027-04-01; access still active.")
    add_user(branch_b, "Hypothesis B: capture memory image of finance-ws-12.")
    add_assistant(branch_b, "Memory image hash sha256:aa11bb22cc33dd44 captured.")
    save_session(branch_a)
    save_session(branch_b)
    print(
        f"Branch A parent={branch_a['parent_id']} msgs={len(branch_a['messages'])}; "
        f"Branch B parent={branch_b['parent_id']} msgs={len(branch_b['messages'])}"
    )
    assert branch_a["parent_id"] == resumed["id"]
    assert branch_b["parent_id"] == resumed["id"]
    assert branch_a["messages"] is not branch_b["messages"]

    print("\n=== Demo 3: Summarize ===")
    long_s = new_session()
    turns = [
        ("user", "Collect memory image of finance-ws-12 for NG-2027-1142."),
        ("assistant", "Image hash sha256:aa11bb22cc33dd44 stored in evidence locker."),
        ("user", "Quarantine finance-ws-12."),
        ("assistant", "Host finance-ws-12 quarantined via EDR."),
        ("user", "Open legal hold."),
        ("assistant", "Legal hold L-2027-44 opened for mailbox j.patel@northgate.com."),
        ("user", "Check firewall egress to 198.51.100.88."),
        ("assistant", "Deny rule applied; no further bytes observed after 03:05."),
        ("user", "Status for day-shift handoff?"),
        ("assistant", "Awaiting HR confirmation and malware sandbox detonation."),
    ]
    for role, text in turns:
        if role == "user":
            add_user(long_s, text)
        else:
            add_assistant(long_s, text)
    print(f"Before summarize: {len(long_s['messages'])} messages")
    summarize_session(long_s, keep_recent=2)
    print(f"After summarize: {len(long_s['messages'])} messages kept")
    save_session(long_s)
