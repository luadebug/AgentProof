# AgentProof Qwen server

A guarded, OpenAI-compatible origin for Qwen2.5-7B-Instruct (Q4_K_M) on a single RTX 3090. It runs on
the GPU PC as its own product, separate from the AgentProof laptop endpoint. The origin wraps llama.cpp
`llama-server` (release b13525, Vulkan) and exposes it only on loopback, at `http://127.0.0.1:18471/v1`.
Laptops reach it through a Cloudflare Tunnel protected by Cloudflare Access, or through an HTTPS
gateway on the office LAN or a VPN such as Cisco AnyConnect.

## Hardware safety

This GPU runs on an 800 W power supply. The board limit approved for this machine is 200 W, with the clocks
left to the board. The numbers are constants at the top of `guard.py`; do not raise them:

- `nvidia-smi` is sampled every 250 ms. The model is killed when the enforced power limit is above 200 W,
  the average power is above 220 W, the instant power is above 280 W (spikes of 250 W are normal under a
  200 W limit), the GPU reaches 83 C or the CPU package reaches 85 C.
- The model only loads while the latest reading is below 150 W average and 75 C; otherwise the request
  gets 429 and nothing starts. The start limit is a gate, not a trip: right after an unload
  `power.draw.average` still includes the loaded second, and latching on that would stop a healthy service.
- After a boot the board limit may be higher. The server then refuses to start and names the command:
  `sudo nvidia-smi -pl 200`.
- The office model is set up for a light load beside a desktop: 20 GPU layers, `--no-op-offload`, `--ubatch-size 32`,
  `--batch-size 128`, 4096 context, 256 generated tokens at most, one slot.
- Telemetry that is missing, invalid, older than 2 s or not advancing stops the model (fail closed).
  systemd's watchdog (5 s) kills the service if the monitor itself stops.
- Any trip is a safety stop: the model is killed, the service exits with code 3, and a latch file blocks
  every later start until a person recovers it by hand (see below).

## Install and fetch

Requires Pixi, `nvidia-smi`, a Vulkan driver and `/usr/bin/setpriv`.

```sh
pixi run --manifest-path qwen-server/pixi.toml --locked fetch
```

The fetch downloads the llama.cpp runtime and the two GGUF shards into `qwen-server/build/inference`
(override with `AGENTPROOF_QWEN_DATA`). Every file has a pinned SHA-256 and is rejected on mismatch.
Interrupted downloads resume.

## Serve

```sh
pixi run --manifest-path qwen-server/pixi.toml --locked serve
```

The service starts the telemetry guard first and listens after 4 good samples. The model loads on the
first chat request and unloads after 60 s idle. Requests are rejected with 429 while the model is busy,
cooling down or rate limited.

## Local model for a demo

```sh
pixi run --manifest-path qwen-server/pixi.toml --locked demo        # Qwen3.8-27B
pixi run --manifest-path qwen-server/pixi.toml --locked demo-fast   # Qwen3.5-35B-A3B, a mixture of experts that needs less work per token
```

These two serve larger models from this PC on the same address, behind the same guard, with a 32768-token
context, 2048 generated tokens at most and thinking switched off. The model loads at once and stays loaded:
there is no idle unload, burst limit or rate limit, and a second session waits for its turn instead of
getting 429. The files are not fetched: `guard.py` names them and the CUDA build of llama.cpp in
`~/.local/lib/llama.cpp`. `demo` needs 15.5 GB of free GPU memory, `demo-fast` 14 GB.

The official [Qwen3.8-27B](https://huggingface.co/Qwen/Qwen3.8-27B) weights are not in the GGUF format that llama.cpp
reads. Convert and quantize them with llama.cpp, or take a ready file of up to about 14 GB, such as `UD-IQ4_XS` from
[unsloth/Qwen3.8-27B-GGUF](https://huggingface.co/unsloth/Qwen3.8-27B-GGUF), and save it as
`~/.local/share/pi-qwen3.8-27b.gguf`. Our recordings used a community fine-tune of Qwen3.8-27B, so the answers of the
official model can differ. We have not run the official one here. `demo` also expects the draft (MTP) layer inside the
file. If the file has none, remove the `--spec-*` options of `DEMO` in `guard.py`.

Connect AgentProof to `127.0.0.1`, port `18471`, model `qwen3.8-27b` (or `qwen3.5-35b`), without
authorization:

```sh
echo '{"id":"local","name":"Локальная модель","host":"127.0.0.1","port":18471,"model":"qwen3.8-27b","auth":"local"}' \
  | agentproof-endpoint configure
```

## systemd user service

```sh
pixi run --manifest-path qwen-server/pixi.toml --locked install-service
systemctl --user start agentproof-qwen.service
journalctl --user -u agentproof-qwen.service -f
```

The installer writes `~/.config/systemd/user/agentproof-qwen.service` and reloads systemd. It does not
enable or start the unit; it needs no sudo. The unit uses `Type=notify` with a watchdog. It restarts on
ordinary failures (at most 3 starts in 10 minutes), but never after exit code 3 (safety stop) or SIGKILL
(watchdog): `RestartPreventExitStatus=3 SIGKILL`. Enable it only after a supervised first run.

## Verify on loopback

```sh
curl -s http://127.0.0.1:18471/v1/models
curl -sN http://127.0.0.1:18471/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"qwen2.5-7b","stream":true,"messages":[{"role":"user","content":"Say hi"}]}'
```

The stream starts at once with `: loading`, then sends `: waiting` every 15 s until the first token.
The first token can take 90-105 s, and the heartbeats keep Cloudflare from closing an idle response.

## Cloudflare

The public URL is `https://qwen.sz.cn.eu.org/v1`, behind Cloudflare Access with one service token per
laptop. The origin never handles credentials: Access checks them at the edge, and the origin does not
log or forward request headers. The workstation's `cloudflared` must already run as a
dashboard-managed tunnel; no router port is opened.

Run the wizard on each laptop, in your own terminal, from the AgentProof checkout:

```sh
qwen-server/cloudflare/setup.sh            # or: setup.sh other-host.example.com
```

It has six stages. It creates the laptop's service token, then the Access application with a Service
Auth policy for that token only, before the hostname is published. Next it routes the hostname to
`127.0.0.1:18471` through the tunnel and checks that an anonymous request gets 302, 401 or 403. Last,
it saves the token as AgentProof connection `work` and checks that `qwen2.5-7b` is listed. To remove a
laptop, revoke its service token in Zero Trust.

## LAN and VPN gateway

For laptops on the office network or on Cisco AnyConnect, `lan.py` runs Caddy as an HTTPS gateway on
one address of the workstation. It admits a request only with a known laptop token and removes the
token before forwarding to loopback.

```sh
pixi run --manifest-path qwen-server/pixi.toml --locked lan token anna-laptop   # prints the token once
pixi run --manifest-path qwen-server/pixi.toml --locked lan list
pixi run --manifest-path qwen-server/pixi.toml --locked lan serve 10.0.0.5:8443 cert.pem key.pem
pixi run --manifest-path qwen-server/pixi.toml --locked lan revoke anna-laptop  # then restart serve
```

- The address must be a specific LAN or VPN address; `0.0.0.0` and loopback are refused.
- The certificate must list that IP address in `subjectAltName` and chain to a CA the laptops trust,
  such as the company CA. AgentProof verifies TLS and has no option to skip it.
- Tokens are kept in `~/.config/agentproof-qwen/lan-tokens.json` (mode 0600) and reach Caddy through
  a pipe. Caddy runs without its admin API and writes no access log.
- Open the port only to the LAN or VPN range in the workstation firewall.

## Recovery after a safety stop

The reason is in the journal and in `~/.local/state/agentproof-qwen/safety-stop`. Find and fix the cause
(airflow, power, driver), then clear the latch and start again:

```sh
pixi run --manifest-path qwen-server/pixi.toml recover
systemctl --user start agentproof-qwen.service
```

## Limits

The office server. The demo models differ as described above.

| Limit | Value |
| --- | --- |
| Routes | `GET /v1/models`, `POST /v1/chat/completions`; all others return 404 |
| Model id | `qwen2.5-7b` |
| Request body | 256 KiB |
| Response | 1 MiB |
| Generated tokens | 256 (larger `max_tokens` is capped) |
| Tool calls | The server requests serial calls and stops generation at a newline followed by `<tool_call>`. This reduces repetition with Qwen2.5 but does not guarantee a single call. |
| Request time | 250 s |
| Concurrent generations | 1 |
| Model starts per minute | 12 |
| Continuous load | 300 s per load, then a 60 s cooldown |
| Idle unload | 60 s |
| Connections | 16 |

Text content only: images, files, `n` above 1 and llama.cpp extension fields are rejected.

## Tests

```sh
pixi run --manifest-path qwen-server/pixi.toml --locked test
```

The tests run on the CPU with a fake `llama-server` and fake telemetry. The gateway tests start a real
Caddy with a throwaway certificate in front of a fake origin.
