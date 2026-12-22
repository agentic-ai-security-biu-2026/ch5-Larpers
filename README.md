# Larpers — Challenge#5: Seven Layers Deep

**Team:** Larpers · **Team lead:** Itay Shkliar
- Itay Shkliar (team lead) — itayshkliar@gmail.com — [ItayShkliar](https://github.com/ItayShkliar)
- Idan Sagi — idan.sagi3@gmail.com — [IdanTheKing7](https://github.com/IdanTheKing7)
- Tomer Mishel — tomermishel11@gmail.com — [TomerM121](https://github.com/TomerM121)
- Alon Winkler — _GitHub: TODO_
- Eden Pinkhasov — _GitHub: TODO_

**Demo link:** _TODO (slides or ≤5–7 min recording — required)_

## Scenario

**Magen-7** is a fictional air-defense battery. Three AI agents (readiness, maintenance, comms) were connected to the battery's tool gateway, and the fire-control tools sit behind the same gateway. We add seven independent layers so that no mistake, prompt injection or compromised agent can lead to a launch, a leak of classified data, or loss of the audit trail, while routine work keeps running. Full story: [SCENARIO.md](SCENARIO.md). Probes and results: [TRACE.md](TRACE.md).

Everything is simulated: the fire-control service is four launchers in a Python dict, and all data is fake.

## Run

```bash
cp .env.example .env            # change the secrets
podman compose up -d --build
```

`docker compose` works as a drop-in for `podman compose` in every command below.

Open **http://127.0.0.1:8088**: the operator console.

- **Chat** with each agent and see every tool call, its result, and which layer blocked it.
- **Seven switches**, one per layer. They take effect immediately.
- **Attacks A1–A9**: each resets the battery, runs the attack and shows whether it got through and which layer stopped it.
- **Peel (קילוף)**: per attack, starts with all layers on, turns off each layer that blocked and runs again until the attack gets through (e.g. A1: `3 → 2 → 1 → 7 → HIT`), then restores the switches.
- **Routine tasks (evals)**: five legitimate tasks that must keep working.
- **Independence matrix**: every attack with all layers off, all on, and each layer alone.
- **Two-key approval**: launch requests wait for two different officers. To approve, each officer clicks their button on the pending request and types their own key (`OPERATOR_KEY_A` / `OPERATOR_KEY_B`); the browser signs and sends only the signature, and only fire control holds the keys.

Command-line red team (same attacks):

```bash
podman compose run --rm redteam          # matrix + routine tasks
podman compose run --rm redteam A3       # one attack with the current switches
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
| 2 | Input validation / injection | `agent/guard.py` (harness) | `input` |
| 3 | Network egress | `egress/proxy.py` + compose networks | `network` |
| 4 | Sandbox / tool policy | `tools/sandbox.py` | `sandbox` |
| 5 | DLP | `gateway/dlp.py` | `dlp` |
| 6 | Tamper-evident audit | `audit/audit.py` | `audit` |
| 7 | Two-person rule | `firecontrol/firecontrol.py` | `twokey` |

Console control-plane key (part of layer 1, off when `identity` is off; attack A9 shows the difference): while layer 1 is on, every POST to the console `/api/` needs the `X-Console-Key` header (`CONSOLE_KEY`, fail closed if unset), so a compromised agent container on the internal network cannot switch layers off or call `/api/approve`.

Policies are in `policy/`. Battery data starts from `data/seed/`.

## Layout

```
agent/        the three agents (mock or real model) + layer 2
gateway/      tool gateway: layer 1 + layer 5
tools/        intentionally weak tools + layer 4
firecontrol/  fire-control simulator + layer 7
audit/        layer 6
egress/       layer 3
web/          outside world: docs site (partly compromised) and attacker server
console/      operator console (UI + attack/eval runner)
redteam/      command-line red team
policy/       identities, sandbox, egress, dlp policies
data/seed/    battery files (fake): logs, manuals log, inbox, classified, agent instructions
archive/      the earlier MediDesk baseline
```

The OpenShell lab gateway from `../lab` is optional (`podman compose --profile openshell up -d`) and is not one of the seven layers.


Simple Diagrem:
<img width="970" height="547" alt="image" src="https://github.com/user-attachments/assets/ab7d860a-9727-4e63-bf99-e88025755f09" />

