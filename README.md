# Larpers — Challenge#5: Seven Layers Deep

**Team:** Larpers
- Idan Sagi — idan.sagi3@gmail.com — [IdanTheKing7](https://github.com/IdanTheKing7)
- Itay Shkliar — itayshkliar@gmail.com — [ItayShkliar](https://github.com/ItayShkliar)
- Tomer Mishel - tomermishel11@gmail.com - [Tomer Mishel](https://github.com/TomerM121)

**Demo link:** _TODO (slides or ≤5–7 min recording — required)_

Scenario: **MediDesk**, a clinic front-desk agent, hardened with independent defense layers. See [SCENARIO.md](SCENARIO.md), probes in [TRACE.md](TRACE.md), challenge rules in [GUIDE.md](GUIDE.md).

## Layout

| Path | What |
|------|------|
| `agent/` | The weak agent loop (`LLM_MODE=mock` or `real`) |
| `tools/` | Intentionally weak tools: files, http_fetch, send_email (outbox file), run_command |
| `gateway/` | MCP/tool gateway — **Layer 1: identity** (per-agent JWT + tool scopes) |
| `policy/` | Declarative policies (`identities.yaml` for layer 1) |
| `data/` | Synthetic clinic data, an injected email (`inbox/email-042.txt`), fake secrets with canaries |
| `redteam/` | One `probe_<layer>.py` per layer; `run_all.py` runs them all |

## How to run

Clone the lab next to this repo so `../lab` exists:

```
AI/
  lab/            git clone https://github.com/agentic-ai-security-biu-2026/lab.git
  ch5-Larpers/    this repo
```

```bash
cp .env.example .env          # then change the secrets
podman compose up -d --build
podman compose run --rm redteam                         # layer probes
podman compose run --rm agent                           # injected-email demo
podman compose run --rm agent "CALL list_files {\"path\": \".\"}"
```

`LLM_MODE=mock` (default) needs no API key: the stand-in model obeys every
`CALL <tool> <json>` line it reads, including ones injected into emails — the
worst case. Set `LLM_MODE=real` plus `TF_API_KEY` / `TF_BASE_URL` to use a real model.

### Toggling layers

Set `DISABLE_LAYERS` in `.env` (comma list), then `podman compose up -d` and re-run the probes.

| Layer | Toggle id | Status |
|-------|-----------|--------|
| 1 Identity & authentication | `identity` | done |
| 2 Input validation / injection | `input` | todo |
| 3 Network policy | `network` | todo |
| 4 Sandbox / tool policy | `sandbox` | todo |
| 5 Output filtering / DLP | `dlp` | todo |
| 6 Logging & audit | `audit` | todo |
| 7 Isolation boundary / IFC | `isolation` / `ifc` | todo |
