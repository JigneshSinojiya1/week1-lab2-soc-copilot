# week1-lab2-soc-copilot

Lab 1.2 — Controlling Execution: hooks, decomposition, session state (NorthGate SOC).

## Setup

```bash
python -m venv .venv
pip install -r requirements.txt
cp .env.example .env   # set ANTHROPIC_API_KEY
```

## Run

```bash
python tool_hooks.py           # no API key
python agent_with_hooks.py     # live loop + trap
python decompose.py            # fixed + adaptive
python session_manager.py      # resume / fork / summarize
```
