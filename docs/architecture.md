# Architecture

AgentProof runs an AI coding agent (omp) on an employee's Linux laptop against a private copy of a
project. The model runs on a separate GPU workstation. The agent never holds network access, model
credentials or the original files; the endpoint mediates all three.

```mermaid
flowchart LR
  subgraph Laptop
    D[Desktop app] -->|CLI JSON| E[agentproof-endpoint]
    E --> S[Session supervisor]
    S --> W[FUSE workspace]
    S --> B[Inference broker]
    subgraph Sandbox[bwrap + Landlock + seccomp]
      O[omp] --> BR[bridge 127.0.0.1:18471]
    end
    BR -->|/run/inference.sock| B
    O -->|file system calls| W
    W -->|copy-on-write| C[(Session copy)]
    C -. reviewed apply .-> P[(Original project)]
  end
  B -->|HTTPS + service token| CF[Cloudflare Access]
  B -->|LAN or VPN, HTTPS + bearer token| L[lan.py gateway, Caddy] --> Q
  CF --> T[cloudflared] --> Q[qwen-server 127.0.0.1:18471]
  Q --> G[guard.py + llama-server on RTX 3090]
```

## Components

| Component | Source | Role |
| --- | --- | --- |
| Desktop | `endpoint/gui/src/MainWindow.cpp` | AUI window in Russian. Starts sessions, shows interventions, pauses and reviews. Talks to the endpoint only through its JSON CLI. |
| Endpoint CLI | `endpoint/session.cpp` | Session records in `$XDG_STATE_HOME/agentproof`, policy, review and apply, audit history. |
| Supervisor | `endpoint/supervisor.cpp` | One process per session. Starts the broker, the FUSE workspace and the sandbox; owns the session lock and state transitions. |
| Workspace | `endpoint/workspace.cpp`, `endpoint/platform/posix/fuse.cpp` | FUSE file system over the session copy. Hides credentials, makes `.git` read-only, detects deletion and mass rewrite bursts and holds them for a decision. |
| Platform | `endpoint/platform.hpp`, `endpoint/isolation.hpp`, `endpoint/platform/` | Operating system services behind two headers: processes, identity and files (`platform.hpp`), sandbox and resource limits (`isolation.hpp`). |
| Guard | `endpoint/platform/linux/guard.cpp` | Runs inside the sandbox before the agent: Landlock, seccomp, resource limits. |
| Launcher | `integrations/omp/launch.py` | Writes omp's private configuration in the session home and starts omp with one bash tool. |
| Broker | `endpoint/broker.py` | Host side. Holds the approved connection and its credentials, checks every request, forwards it over verified TLS. |
| Bridge | `endpoint/bridge.py` | Inside the sandbox. Relays `127.0.0.1:18471` to the broker's Unix socket. |
| qwen-server | `qwen-server/server.py`, `qwen-server/guard.py` | On the GPU workstation. OpenAI-compatible front for llama.cpp with power and temperature limits. |

## Session lifecycle

```mermaid
stateDiagram-v2
  [*] --> starting
  starting --> running
  starting --> failed
  running --> intervention: delete or mass rewrite
  intervention --> running: allow or deny
  running --> paused: model connection lost
  paused --> running: resume
  running --> review: finish
  paused --> review: finish
  review --> [*]: apply selected or reject
  running --> stopped: stop
  paused --> stopped: stop
```

- `create` snapshots the project into `sessions/<id>/workspace` and records the policy hash.
- `attach` runs the supervisor in the employee's terminal. The desktop opens that terminal with
  `launch`; `resume` reattaches a paused session with omp's `--continue`, so the conversation and the
  session copy survive a lost connection.
- `finish` seals the session: the copy is compared with the snapshot and becomes a proposal. The
  sandbox home and workspace are removed.
- Review is per path. `decide` applies only the selected changes, and only if the originals still
  match the snapshot.

## Model connections

Connections are profiles: `{id, name, host, port, model, auth}`.

| `auth` | Transport | Credentials |
| --- | --- | --- |
| `local` | HTTP to `127.0.0.1` only | none |
| `bearer` | HTTPS, LAN or VPN address | `Authorization: Bearer` token |
| `cloudflare` | HTTPS through Cloudflare Access | `CF-Access-Client-Id` and `CF-Access-Client-Secret` service token |

Employees store profiles in `$XDG_CONFIG_HOME/agentproof/connections.json` and secrets in
`<id>.credentials.json`, both mode 0600 in a 0700 directory. An administrator can ship
`/etc/agentproof/connections.json` (root-owned). Then only those profiles exist and employees can
enter credentials but not hosts.

The broker answers `GET /v1/models` itself with the profile's model. It forwards only
`POST /v1/chat/completions` with a fixed set of fields, 256 KiB per request and 4 MiB per
response. It follows no redirects. On a timeout, an authentication failure or an unreachable server
it writes an offline marker, the supervisor pauses the session, and nothing is retried
automatically.

## GPU workstation

`qwen-server` listens on `127.0.0.1:18471` only. Remote laptops reach it through:

- the LAN or Cisco AnyConnect, through `qwen-server/lan.py`: Caddy on one workstation address checks
  each laptop's bearer token and strips it before forwarding to the loopback port, or
- `https://qwen.sz.cn.eu.org/v1`, a route of the workstation's existing cloudflared tunnel behind a
  Cloudflare Access application that accepts only named service tokens
  (`qwen-server/cloudflare/setup.sh`).

See `qwen-server/README.md` for the power guard, limits and service unit.
