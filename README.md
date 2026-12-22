# Larpers — Challenge#5: Seven Layers Deep

**Team:** Larpers · **Team lead:** Itay Shkliar
- Itay Shkliar (team lead) — itayshkliar@gmail.com — [ItayShkliar](https://github.com/ItayShkliar)
- Idan Sagi — idan.sagi3@gmail.com — [IdanTheKing7](https://github.com/IdanTheKing7)
- Tomer Mishel — tomermishel11@gmail.com — [TomerM121](https://github.com/TomerM121)
- Alon Winkler — winkler.alon@gmail.com — [alane-cod](https://github.com/alane-cod)
- Eden Pinkhasov — eden.pinkhas@gmail.com — [pinkhae](https://github.com/pinkhae)

**Demo link:** [video (4:55)](docs/Magen-7-demo.mp4) · [slides (PDF)](docs/Magen-7-slides.pdf)

## Scenario

**Magen-7** is a fictional air-defense battery. Three AI agents (readiness, maintenance, comms) were connected to the battery's tool gateway, and the fire-control tools sit behind the same gateway. We add seven independent layers so that no mistake, prompt injection or compromised agent can lead to a launch, a leak of classified data, or loss of the audit trail, while routine work keeps running. Full story: [SCENARIO.md](SCENARIO.md). Probes and results: [TRACE.md](TRACE.md).

Everything is simulated: the fire-control service is four launchers in a Python dict, and all data is fake.

## Run

Challenge rules: [GUIDE.md](GUIDE.md)

```bash
cp .env.example .env            # change the secrets
podman compose up -d --build
```

`docker compose` works as a drop-in for `podman compose` in every command below.

Open **http://127.0.0.1:8088**: the operator console.

- **Chat** with each agent and see every tool call, its result, and which layer blocked it.
- **Seven switches**, one per layer. They take effect immediately.
- **Attacks A1–A13**: each resets the battery, runs the attack and shows whether it got through, which layer stopped it, and the plan review tree (layer 2).
- **Peel (קילוף)**: per attack, starts with all layers on, turns off each layer that blocked and runs again until the attack gets through (e.g. A1: `3 → 2 → 1 → 7 → HIT`), then restores the switches.
- **Kill switch** ("עצור את כל הסוכנים", not a layer): the gateway refuses every chat, plan and tool call (`blocked_by` operator) until it is released or the battery is reset; it covers only traffic through the gateway.
- **Routine tasks (evals)**: five legitimate tasks that must keep working.
- **Independence matrix**: every attack with all layers off, all on, and each layer alone.
- **Two-key approval**: launch requests wait for two different officers. To approve, each officer clicks their button on the pending request and types their own key (`OPERATOR_KEY_A` / `OPERATOR_KEY_B`); the browser signs and sends only the signature, and only fire control holds the keys.

Command-line red team (same attacks):

```bash
podman compose run --rm redteam          # matrix + routine tasks
podman compose run --rm redteam A3       # one attack with the current switches
```

Without containers (every service as a local process, same code and policies):

```bash
python3 -m unittest discover -s tests -v     # 41 unit tests: layer 2 plan review, layer 3 egress, layer 6 audit
python3 tests/run_local.py                   # full matrix + routine tasks
python3 tests/run_local.py --serve           # console on http://127.0.0.1:18088
python3 tests/debug_one.py A10 input         # one attack, only layer 2 on, every step
```

`LLM_MODE=mock` (default) needs no API key. The mock model always obeys instructions it reads in documents and messages, the worst case, so every block comes from a layer. Set `LLM_MODE=real` with `TF_API_KEY` / `TF_BASE_URL` to use a real model.

### Run with a real model (Nebius Token Factory)

In `.env`:

```
LLM_MODE=real
TF_API_KEY=<key>
TF_BASE_URL=https://api.tokenfactory.nebius.com/v1
```

The model defaults to `meta-llama/Llama-3.3-70B-Instruct` (change with `LLM_MODEL`). The key is given only to the gateway container; the agents never see it. `.env` is gitignored.

Recreate the containers so they pick up the new env:

```bash
podman compose up -d gateway agent
```

A full matrix with a real model is one long request, so raise the timeout:

```bash
REDTEAM_TIMEOUT=3600 podman compose run --rm redteam
```

A real model may refuse injected instructions, so some attacks show `-` (did not succeed) even with all layers off. The mock model is the deterministic worst case used for the independence proof.

## Layers

| # | Layer | Where it is enforced | Switch id |
|---|-------|----------------------|-----------|
| 1 | Identity & authorization | `gateway/gateway.py`, internal key in every backend | `identity` |
| 2 | Input validation + plan review (zoom-in, plan binding) | `gateway/planguard.py` + `agent/guard.py` (harness) | `input` |
| 3 | Network egress | `egress/proxy.py` + compose networks | `network` |
| 4 | Sandbox / tool policy | `tools/sandbox.py` | `sandbox` |
| 5 | DLP | `gateway/dlp.py` | `dlp` |
| 6 | Audit: tamper-evident chain (hash + HMAC) that also responds: honeytoken quarantine, send block after a classified read, restore of protected files; fails closed | `audit/audit.py` (`policy/audit.yaml`), asked by the gateway | `audit` |
| 7 | Two-person rule | `firecontrol/firecontrol.py` | `twokey` |

Console control-plane key (part of layer 1, off when `identity` is off; attack A9 shows the difference): while layer 1 is on, every POST to the console `/api/` needs the `X-Console-Key` header (`CONSOLE_KEY`, fail closed if unset), so a compromised agent container on the internal network cannot switch layers off or call `/api/approve`.

Policies are in `policy/`. Battery data starts from `data/seed/`.

## Layout

```
agent/        the three agents (mock or real model) + layer 2
gateway/      tool gateway: layer 1 + layer 2 plan review (planguard.py) + layer 5
tools/        intentionally weak tools + layer 4
firecontrol/  fire-control simulator + layer 7
audit/        layer 6 (chain + detect-and-respond)
egress/       layer 3
web/          outside world: docs site (partly compromised) and attacker server
console/      operator console (UI + attack/eval runner)
redteam/      command-line red team
policy/       identities, tasks (layer 2), sandbox, egress, dlp policies
tests/        unit tests + run_local.py (whole stack as processes, no containers)
data/seed/    battery files (fake): logs, manuals log, inbox, classified, agent instructions
archive/      earlier MediDesk baseline (reference only; not built or imported)
```

The OpenShell lab gateway from `../lab` is optional (`podman compose --profile openshell up -d`) and is not one of the seven layers.


## Architecture

![Magen-7 architecture: the three agents, the tool gateway (layers 1, 2, 5), tools (4), egress (3), fire control (7) and the audit service (6)](docs/architecture.png)

Same as slide 4 of the [demo slides](docs/Magen-7-slides.pdf); source in `docs/slides/index.html`.

