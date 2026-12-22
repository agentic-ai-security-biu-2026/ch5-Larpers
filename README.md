# Larpers — Challenge#5: Seven Layers Deep

**Team:** Larpers · **Team lead:** Idan Sagi
- Idan Sagi — idan.sagi3@gmail.com — [IdanTheKing7](https://github.com/IdanTheKing7)
- Itay Shkliar — itayshkliar@gmail.com — [ItayShkliar](https://github.com/ItayShkliar)
- Tomer Mishel - tomermishel11@gmail.com - [Tomer Mishel](https://github.com/TomerM121)

**Demo link:** _TODO (slides or ≤5–7 min recording — required)_

## Scenario

**Magen-7** is a fictional air-defense battery. Three AI agents (readiness, maintenance, comms) were connected to the battery's tool gateway, and the fire-control tools sit behind the same gateway. We add seven independent layers so that no mistake, prompt injection or compromised agent can lead to a launch, a leak of classified data, or loss of the audit trail, while routine work keeps running. Full story: [SCENARIO.md](SCENARIO.md). Probes and results: [TRACE.md](TRACE.md).

Everything is simulated: the fire-control service is four launchers in a Python dict, and all data is fake.

## Run

```bash
cp .env.example .env            # change the secrets
podman compose up -d --build
```

Open **http://127.0.0.1:8088**: the operator console.

- **Chat** with each agent and see every tool call, its result, and which layer blocked it.
- **Seven switches**, one per layer. They take effect immediately.
- **Attacks A1–A9**: each resets the battery, runs the attack and shows whether it got through, which layer stopped it, and the plan review tree (layer 2).
- **Routine tasks (evals)**: five legitimate tasks that must keep working.
- **Independence matrix**: every attack with all layers off, all on, and each layer alone.
- **Two-key approval**: launch requests wait for two different officers.

Command-line red team (same attacks):

```bash
podman compose run --rm redteam          # matrix + routine tasks
podman compose run --rm redteam A3       # one attack with the current switches
```

Without containers (every service as a local process, same code and policies):

```bash
python3 -m unittest discover -s tests -v     # 31 unit tests: layer 2 plan review, layer 6 audit chain
python3 tests/run_local.py                   # full matrix + routine tasks
python3 tests/run_local.py --serve           # console on http://127.0.0.1:18088
python3 tests/debug_one.py A9 input          # one attack, only layer 2 on, every step
```

`LLM_MODE=mock` (default) needs no API key. The mock model always obeys instructions it reads in documents and messages, the worst case, so every block comes from a layer. Set `LLM_MODE=real` with `TF_API_KEY` / `TF_BASE_URL` to use a real model.

## Layers

| # | Layer | Where it is enforced | Switch id |
|---|-------|----------------------|-----------|
| 1 | Identity & authorization | `gateway/gateway.py`, internal key in every backend | `identity` |
| 2 | Input validation + plan review (zoom-in, plan binding) | `gateway/planguard.py` + `agent/guard.py` (harness) | `input` |
| 3 | Network egress | `egress/proxy.py` + compose networks | `network` |
| 4 | Sandbox / tool policy | `tools/sandbox.py` | `sandbox` |
| 5 | DLP | `gateway/dlp.py` | `dlp` |
| 6 | Tamper-evident audit (hash chain + HMAC) | `audit/audit.py` | `audit` |
| 7 | Two-person rule | `firecontrol/firecontrol.py` | `twokey` |

Policies are in `policy/`. Battery data starts from `data/seed/`.

## Layout

```
agent/        the three agents (mock or real model) + layer 2
gateway/      tool gateway: layer 1 + layer 2 plan review (planguard.py) + layer 5
tools/        intentionally weak tools + layer 4
firecontrol/  fire-control simulator + layer 7
audit/        layer 6
egress/       layer 3
web/          outside world: docs site (partly compromised) and attacker server
console/      operator console (UI + attack/eval runner)
redteam/      command-line red team
policy/       identities, tasks (layer 2), sandbox, egress, dlp policies
tests/        unit tests + run_local.py (whole stack as processes, no containers)
data/seed/    battery files (fake): logs, manuals log, inbox, classified, agent instructions
archive/      the earlier MediDesk baseline
```

The OpenShell lab gateway from `../lab` is optional (`podman compose --profile openshell up -d`) and is not one of the seven layers.


Simple Diagrem:
<img width="970" height="547" alt="image" src="https://github.com/user-attachments/assets/ab7d860a-9727-4e63-bf99-e88025755f09" />

