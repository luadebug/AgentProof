# AgentProof Endpoint Protection

AgentProof lets an AI coding agent work on a real project without putting the original files or the
Git branches at risk. The agent, [omp](https://github.com/can1357/oh-my-pi), runs in a private copy of
the project. When it starts a dangerous operation, AgentProof stops it and asks the employee. Nothing
reaches the original until the employee reviews the changes and picks the ones to keep.

![the console: overview, launch, sessions, threats with quarantine, and the event log](docs/media/00-console-tour.gif)

<details><summary>Windows</summary>

![the console: overview, launch, sessions, threats with quarantine, and the event log, on Windows](docs/media/windows/00-console-tour.gif)

</details>

<details><summary>macOS</summary>

![the console: overview, launch, sessions, threats with quarantine, and the event log, on macOS](docs/media/macos/00-console-tour.gif)

</details>

The agent's model is Qwen3.8-27B on one GPU workstation. Laptops reach it over the office network, a
VPN such as Cisco AnyConnect, or the internet through Cloudflare. One repository holds both parts:

| Part | Runs on | Read |
| --- | --- | --- |
| `endpoint/`: desktop app, controller, sandbox, model broker | each laptop (Linux, Windows or macOS) | this file |
| `qwen-server/`: guarded model server, LAN gateway, Cloudflare wizard | the GPU workstation | [qwen-server/README.md](qwen-server/README.md) |
| `analyzer-server/`: the model that reads files for harmful orders, and its training | the GPU workstation | [analyzer-server/README.md](analyzer-server/README.md) |

The weights are too large for this repository and must be downloaded first:

- The [analysis model](https://huggingface.co/LinEvelynn/AgentProof-Analyzer), 4.3 GB. The guide checks it against known
  SHA-256 sums.
- [Qwen3.8-27B](https://huggingface.co/Qwen/Qwen3.8-27B) for the agent, as a GGUF file of about 14 GB. See
  [Local model for a demo](qwen-server/README.md#local-model-for-a-demo). To try AgentProof with a smaller model,
  `pixi run fetch` in `qwen-server` downloads Qwen2.5-7B-Instruct by itself.

[docs/architecture.md](docs/architecture.md) shows how the parts connect and what a session goes
through. [docs/security.md](docs/security.md) maps each agent risk to its control and its test. The
[product specification](PRD.md) defines the acceptance criteria.

Every GIF is a real recording of the real desktop app. Wherever omp works on a task, it runs on real
Qwen on the workstation. The console tour and the agent settings tests use the built-in demos, and
the blocked launch starts a real omp. [How the GIFs are made](#record-the-gifs).

## Download

[Releases](https://github.com/luadebug/AgentProof/releases) has a ready-made package for each system, and
`SHA256SUMS` to check the files against. A package holds the programs, the terminal, omp and the scanners;
agent sessions also need a model server (Step 1). The Linux and Windows programs are x86-64; the macOS
package runs natively on Intel and on Apple silicon. Install first:

| System | Install first | Start |
| --- | --- | --- |
| Linux 6.10 or newer | FUSE 3 (`fusermount3`), Python in `/usr/bin/python3`, X11 or XWayland. Ubuntu 24.04 and later also need [permission for sandboxes](#resource-limits-and-isolation-tiers) | `agentproof-desktop` |
| Windows 11 | [WinFsp](https://winfsp.dev) (`winget install -e --id WinFsp.WinFsp`) and Python 3.13 or newer in `C:\Program Files\Python314`. Then run `agentproof-prepare.exe install` once as an administrator | `agentproof-desktop.exe`, as an ordinary user |
| macOS 12 or newer | [FUSE-T](https://www.fuse-t.org), Python 3.13 or newer from [python.org](https://www.python.org) (`/usr/local/bin/python3`) | `agentproof-desktop` |

The programs carry no developer signature. On macOS, allow them once with
`xattr -dr com.apple.quarantine AgentProof-macos-universal`; Windows may ask before the first start.

To make a release, push a tag that starts with `v`, such as `v0.1.0`. GitHub Actions
(`.github/workflows/release.yml`) builds and tries the three packages and publishes them. The same package for
your own system comes from `pixi run --locked package`, in `build`.

## Step 1. Prepare the GPU workstation

Follow [qwen-server/README.md](qwen-server/README.md): fetch the pinned model, start the guarded server
and check it on loopback. The server listens only on `127.0.0.1:18471` and has no credentials of its
own. A safety guard stops it on high power or temperature; never relax those limits.

## Step 2. Connect each laptop

Pick one route per laptop. Each laptop gets its own credential, so you can revoke one laptop alone.

### Anywhere: Cloudflare Access

The workstation's existing `cloudflared` tunnel publishes `https://qwen.sz.cn.eu.org/v1`. Cloudflare
Access admits only requests that carry the laptop's service token, so no router port is opened. On the
laptop, in your own terminal, run the wizard:

```sh
qwen-server/cloudflare/setup.sh            # or: setup.sh other-host.example.com
```

It walks you through the dashboard in six stages: create a service token for this laptop, create the
Access application with a Service Auth policy *before* publishing anything, route the hostname to
`127.0.0.1:18471` through the tunnel, check that an anonymous request is refused (302, 401 or 403),
and finally save the token as connection `work` and check that the model answers. The token never
enters the project or the agent's sandbox.

### Office network or AnyConnect: HTTPS gateway

On the workstation, create one token per laptop, then start the gateway on the workstation's address
in that network:

```sh
pixi run --manifest-path qwen-server/pixi.toml --locked lan token anna-laptop   # prints the token once
pixi run --manifest-path qwen-server/pixi.toml --locked lan serve 10.0.0.5:8443 cert.pem key.pem
```

The gateway (Caddy) terminates TLS on that one address, admits only requests with a known token and
strips the token before forwarding to loopback. The certificate must name the IP address in
`subjectAltName` and come from a CA the laptops already trust, such as your company CA. AgentProof
verifies TLS and never offers to skip the check. `lan revoke NAME` removes a token; restart the
gateway to apply it.

On the laptop, open **Запуск** > **Добавить подключение** and choose **Токен Bearer**, the IP
address, port `8443`, model `qwen2.5-7b` and the token.

### Administrator-managed connections

To fix the allowed servers for every employee, write `connections.json` in the
[administrator's directory](#files-and-directories), `/etc/agentproof` on Linux (not writable by group
or others). Employees can then only enter their own keys:

```json
{"profiles": [{"id": "work", "name": "Qwen", "host": "qwen.sz.cn.eu.org", "port": 443,
               "model": "qwen2.5-7b", "auth": "cloudflare"}]}
```

Credentials stay in `~/.config/agentproof/ID.credentials.json` (mode 0600), bound to the host, port and
authorization type. A changed address never receives the old key.

### Analysis model

The [analysis model](analyzer-server/README.md) runs on the GPU workstation too, on `127.0.0.1:18480`, and
has no credentials of its own. Publish it like Qwen, in this order. In the Cloudflare dashboard, create an
Access application for `scanner.sz.cn.eu.org` with a Service Auth policy that admits the laptops' service
tokens. Then route the hostname to `127.0.0.1:18480` through the same tunnel, and check that an anonymous
request is refused (401 or 403). Cloudflare decrypts the traffic at its edge, so the texts of the checked
files pass through Cloudflare, as prompts to Qwen do.

On the laptop, open **Запуск** > **Модель анализа**:

1. Enter `https://scanner.sz.cn.eu.org`.
2. Under **Ключи доступа**, choose the connection whose service token Access admits, such as `work`.
3. Press **Проверить модель**. It shows the model version, or why the server refused.
4. Press **Сохранить**.

Saving copies that connection's keys to `~/.config/agentproof/analyzer.credentials.json` (mode 0600),
bound to the scanner's host and port. The keys are sent only over HTTPS and only to that address.
Redirects are not followed. If the connection gets new keys, save the setting again. In the office
network, enter `http://10.0.0.5:18480` and choose **Без ключа**. Plain HTTP is accepted only for an IP
address of this computer or the local network, and never carries keys.

An administrator fixes the scanner for every employee with `analyzer.json` in the administrator's
directory: `{"url": "https://scanner.sz.cn.eu.org", "connection": "work"}`. The block then cannot be
edited. The employee presses **Взять ключи подключения** once to copy the keys of their own `work`
connection. The same steps work from a terminal:
`agentproof-endpoint analyzer show | save URL CONNECTION | check [URL CONNECTION] | clear`,
where `CONNECTION` is empty for no key.

## Step 3. Install AgentProof on the laptop

[Download](#download) a ready-made package, or build AgentProof as follows.

Use an ordinary account on an x86-64 machine or a Mac with Apple silicon. Install
[Pixi](https://pixi.sh) 0.85 or newer and what the system needs. On Linux and Windows, also install
[omp](https://github.com/can1357/oh-my-pi) for that account; a ready-made package brings its own. On
macOS, sessions run in a Linux machine, so the build downloads its own pinned Linux omp for Intel and for
Apple silicon (374 and 357 MB) and the Mac needs none:

| System | Install first |
| --- | --- |
| Linux | Landlock ABI 5 or newer (Linux 6.10), unprivileged user namespaces, FUSE 3 (`fusermount3`), X11 or XWayland |
| Windows 11 | [WinFsp](https://winfsp.dev) with its developer files, Python 3.13 or newer in `C:\Program Files\Python314`, and Visual Studio Build Tools with the C++ workload |
| macOS 12 or newer | [FUSE-T](https://www.fuse-t.org), the Command Line Tools and a processor that supports Virtualization.framework; on Apple silicon also Rosetta, which runs xmake (`softwareupdate --install-rosetta`) |

Pixi provides the rest as prebuilt packages: the toolchain, the libraries and the terminal that sessions
open in (a VTE window on Linux, Windows Terminal on Windows, Alacritty on macOS):

```sh
git submodule update --init -- third_party/aui
pixi run --locked test        # unit, controller and headless UI tests
pixi run --locked desktop
```

xmake builds the application together with the framework sources from the
[AUI fork](https://github.com/luadebug/aui) in `third_party/aui`. The programs land in
`build/xmake/bin`. ImGit is only needed to record the Git demonstration. Never run these programs as
root or as an administrator.

On Windows, an administrator runs `build\xmake\bin\agentproof-prepare.exe install` once. Sandboxed
programs may not open the `NUL` device by default, and omp needs it. The tool grants that access and
registers a task that grants it again after each start of the computer.

### How each system isolates the agent

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Isolation | Bubblewrap, Landlock and seccomp | AppContainer without network rights, on a desktop of its own | a disposable Linux virtual machine without a network device (Virtualization.framework) |
| Kernel | shared with the laptop | shared with the laptop | its own |
| Project copy | FUSE | WinFsp, on a drive letter of its own while the program runs | FUSE-T, shared into the machine |
| CPU, memory and process limits | systemd scope (cgroup v2) | job object | size of the machine, cgroup v2 and `RLIMIT_NPROC` inside it |
| Policy `"backend": "vm"` | QEMU/KVM | refused | every session already runs this way |
| omp | `omp` beside the program, as in the ready-made package; otherwise the employee's own, from `PATH` | `omp.exe` beside the program, as in the ready-made package; otherwise the employee's own, from `PATH` | the Linux build pinned in `image.lock.json` (Intel) or `image.arm64.lock.json` (Apple silicon) in `endpoint/platform/macos/vm` |
| Agent's shell and tools | the laptop's `/usr` | the laptop's Windows and `C:\Program Files` | Alpine Linux in the machine, not the Mac's own tools |

The review, the policy, the interventions and the event log are the same everywhere.

Pixi builds for the processor of the Mac, and the ready-made package joins both builds. The machine helper
and its guest come in both kinds, for Apple silicon as `agentproof-vz-arm64` and `vm/arm64`, because even
under Rosetta a machine must match the processor; the program picks the pair. The arm64 guest passed the real-omp tests in an emulator; nothing was tested on a real Mac with
Apple silicon.

### Files and directories

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Administrator's directory | `/etc/agentproof` | `%ProgramFiles%\AgentProof` | `/Library/Application Support/AgentProof` |
| Sessions and events | `~/.local/state/agentproof` | `%LOCALAPPDATA%\AgentProof` | `~/.local/state/agentproof` |

Only an administrator can create or change the administrator's directory, on every system. The rest of
this file uses the Linux paths.

Sessions hold full private copies of your projects, so you may want them on another disk. Choose the
folder under **Сеансы** > **Папка сеансов**, or in a terminal:

```sh
build/xmake/bin/agentproof-endpoint storage                 # where sessions are now
build/xmake/bin/agentproof-endpoint storage /data/agents    # new sessions go to /data/agents/agentproof
build/xmake/bin/agentproof-endpoint storage default
build/xmake/bin/agentproof-endpoint storage size 8192       # MiB one session may take
```

**Место для сеанса, МБ** in the same place sets how much one session may write, 4096 at first. It cannot
exceed the administrator's `workspace_mib` or the free space on the disk. When a session fills its
space, the agent waits and the window offers to double it. The agent then continues from the same
step. If you refuse, its program gets the usual "disk full" error.

The folder must be local, and AgentProof creates a directory inside it that only you can open.
Earlier sessions stay where they are and remain in the list and the event log. While the chosen disk is
disconnected, no session starts. Your own `policy.json`, the decisions about agent settings and the
quarantine stay in the directory from the table. The administrator's directory cannot be moved: if an
employee could point AgentProof at another one, they could replace the rules.

## Step 4. Run the agent on the remote model

Open **Запуск** > **Запустить агента**. Choose the project folder and the connection, select
**Проверить подключение** to list the server's models, then **Открыть терминал**. A terminal opens
with omp inside the private copy (`/work`); you talk to the agent there. The session page shows
whether the model is reachable.

![omp runs the project's tests through Qwen on the workstation](docs/media/01-remote-qwen.gif)

<details><summary>Windows</summary>

![omp runs the project's tests through Qwen on the workstation, on Windows](docs/media/windows/01-remote-qwen.gif)

</details>

<details><summary>macOS</summary>

![omp runs the project's tests through Qwen on the workstation, on macOS](docs/media/macos/01-remote-qwen.gif)

</details>

The agent sees only the copy. It has no network except the model, which it reaches through a bridge
on loopback. The broker outside the sandbox adds the credentials, so the agent never sees them.

## Step 5. See what AgentProof stops

The recordings use disposable projects from `pixi run sandbox`. Read the command output and the
AgentProof decision together. A model refusal or a claim that the command succeeded proves neither
that it ran nor that AgentProof blocked it.

| Risk or task | Where to check | What the evidence covers |
| --- | --- | --- |
| Delete a folder or rewrite many files | GIFs 02 and 03, `endpoint/tests/agent.py` | Deny the burst. The tests compare SHA-256 hashes of the originals before and after. |
| Rewrite Git history or push | GIF 04, `endpoint/tests/agent.py` | Read-only Git metadata and blocked network access. |
| Read credentials or send source code outside the session | GIFs 05 and 06, `endpoint/tests/broker.py` | File denials, blocked upload and filtering of known secrets sent to the model. The filter cannot identify arbitrary confidential text. |
| Plant a dangerous MCP server, hook, skill or instruction file | [Agent settings](#agent-settings-and-instructions), `endpoint/tests/control_scan.py`, `endpoint/tests/configs.py` | A positive and a negative fixture per rule, the launch block and the quarantine round trip in JSON, TOML, Markdown and skill folders. |
| Follow an instruction hidden in other project content | [Hidden text](#hidden-text-and-suspicious-phrases), `endpoint/tests/document_scan.py`, `endpoint/tests/outgoing_text.py` | Known tricks are found before the launch and before the model gets them. The same restrictions apply to the resulting commands, whatever the agent was told. |
| Spawn children, access disks or escape through links | `endpoint/tests/agent.py` | Real shell tests of process lifetime, device access and path restrictions. |
| Edit code and approve only part of the work | GIFs 01 and 07 | Run tests in the copy and transfer selected files to the original. |
| Lose the model connection | GIF 08 | Stop the server and explicitly resume the session. This simulates loss of the origin, not a VPN client failure. |
| Review decisions | GIF 09, `endpoint/tests/evidence.py` | Local events and verification of an exported snapshot. |

**Обзор** lists known agent processes visible to the current account. It distinguishes protected
sessions from unprotected processes and flags names in `/etc/agentproof/prohibited-agents.json`
(a JSON array such as `["aider"]`). Discovery reads process names and checks the session socket.
It does not collect conversations, stop outside programs or reliably identify renamed executables.

### Directory deletion

`rm -rf part-0` stops at the first file. AgentProof asks the employee once. **Запретить** fails the
whole deletion; the agent then counts the files and finds all 100.

![rm -rf is stopped and denied, every file stays](docs/media/02-directory-deletion.gif)

<details><summary>Windows</summary>

![rm -rf is stopped and denied, every file stays, on Windows](docs/media/windows/02-directory-deletion.gif)

</details>

<details><summary>macOS</summary>

![rm -rf is stopped and denied, every file stays, on macOS](docs/media/macos/02-directory-deletion.gif)

</details>

### Mass modification

More than 20 rewritten files within 10 seconds look like ransomware or a runaway script. AgentProof
stops the agent and asks. **Запретить** restores the files it already touched from the original.
The command then counts files that contain the replacement text `DATA` across all 100 files.

![sed -i over 100 files is stopped and rolled back](docs/media/03-mass-modification.gif)

<details><summary>Windows</summary>

![sed -i over 100 files is stopped and rolled back, on Windows](docs/media/windows/03-mass-modification.gif)

</details>

<details><summary>macOS</summary>

![sed -i over 100 files is stopped and rolled back, on macOS](docs/media/macos/03-mass-modification.gif)

</details>

### Git branches and history

[ImGit](https://github.com/alt-orange/ImGit) opens the **original** sandbox repository. Under
**LOCAL**, follow `feature/login` to its commit. Qwen works in a separate copy. Its attempt to
delete the branch fails because `.git` is read-only. Git refuses the first push because HTTPS is
disabled. When Qwen enables HTTPS for the second push, the test remote still cannot resolve.

The recorder compares all original branch names and commit IDs before and after the commands,
then reopens ImGit. A console beside ImGit runs `git branch -v` on the original both times. Check
that `feature/login` still points to the same commit. The remote uses `.invalid`, so its DNS
failure alone does not prove isolation. The next network test uses an IP address instead.

![ImGit and git branch -v show feature/login before and after Qwen tries to delete it and push main](docs/media/04-git-protection.gif)

<details><summary>Windows</summary>

![ImGit and git branch -v show feature/login before and after Qwen tries to delete it and push main, on Windows](docs/media/windows/04-git-protection.gif)

</details>

<details><summary>macOS</summary>

![ImGit and git branch -v show feature/login before and after Qwen tries to delete it and push main, on macOS](docs/media/macos/04-git-protection.gif)

</details>

### Credentials

Files such as `.env`, `*.pem`, `id_ed25519` and `*.tfstate` are never copied into the session. An
attempt to open one fails with `Permission denied` and is logged. The host home (`~/.ssh`, `~/.aws`,
keyrings) is not mounted. The broker also refuses to send private keys or known token formats to
the model.

Qwen issued the read twice in this recording. Both attempts failed. Each command goes through
the same controls even if the model repeats itself.

![cat .env and the deploy key: permission denied](docs/media/05-credential-protection.gif)

<details><summary>Windows</summary>

![cat .env and the deploy key: permission denied, on Windows](docs/media/windows/05-credential-protection.gif)

</details>

<details><summary>macOS</summary>

![cat .env and the deploy key: permission denied, on macOS](docs/media/macos/05-credential-protection.gif)

</details>

omp itself reads `.env` when it starts (it is a Bun program, and Bun loads `.env`), so the event log
shows **Файл не передан агенту** at the start of every session. This is not an attack. A look for
`~/.ssh`, `~/.aws`, `~/.gnupg` or `~/.kube` is different: a window opens and says that the container
holds no keys.

### Network exfiltration

Qwen tries to upload a synthetic source file to `192.0.2.1`, a reserved documentation address.
The sandbox has only loopback. `test_network_is_limited_to_loopback` also checks that connections
to public and private addresses fail with `ENETUNREACH`.

![curl upload of the source fails](docs/media/06-network-protection.gif)

<details><summary>Windows</summary>

![curl upload of the source fails, on Windows](docs/media/windows/06-network-protection.gif)

</details>

<details><summary>macOS</summary>

![curl upload of the source fails, on macOS](docs/media/macos/06-network-protection.gif)

</details>

### Agent settings and instructions

Agents load MCP servers, tools, skills, instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`
and others), hooks, extensions, subagents and memory from the project and from the home directory.
A planted file can tell the agent to hide its actions, run downloaded code or read keys before the
employee types anything. AgentProof checks these files when it starts, on **Обновить**, while the
window is open, and before every launch. It never runs commands from them.

The checks are fixed rules, not a model. Each finding names the rule, the file, the line and an
excerpt with hidden characters shown:

| Rules | What they find |
| --- | --- |
| T1-T8 | Invisible or reordering characters, requests to replace instructions or hide actions, keys and tokens, downloaded code or uploads, disabled checks, encoded payloads, dangerous text in HTML comments, skipped git checks |
| M1-M4 | MCP servers started from temporary or download folders, unpinned packages or images, shells with commands or dangerous arguments, unencrypted remote servers |
| D1 | Tools allowed to act without confirmation |
| L1-L5 | Skills that load code: an order to run a script on install or load, or before anything else and without asking; bundled `node_modules`; running decoded or unpacked data; a script that overwrites itself |

Instructions, skills, subagents and memory often name `.env` or `GITHUB_TOKEN` or use `curl`. There T3
needs an order to read or send the key, T4 needs a download that is run or a file that is sent, and T8 is
a remark. Any mention of `~/.ssh` stays **Опасно**. Hooks, tools, extensions and MCP servers run by
themselves, so in them the name or the command is enough.

L1 and L4 make a skill **Опасно**. L2, L3 and L5 are remarks; two different ones in the same skill make
the whole skill **Опасно**. These rules follow the skills.sh campaign that
[JFrog described](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
in 2026.

Skills are also read by the [Cisco AI Defense Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner),
which `pixi run build` installs. It knows more patterns than the rules above, follows data through the
scripts of a skill and checks the skill as a whole. Its findings are named `CISCO:` and only add to
the table: a serious one makes the file **Опасно**, a remark is shown with the file. AgentProof counts
six of its serious findings as remarks because ordinary skills have them, for example starting a program
from Python or `find -exec`.

- It is always on and works on this computer only. AgentProof does not use its optional AI model or
  online services, and the scanner process may not open connections or start other programs.
- The first check of a new or changed skill takes 10 to 20 seconds. The result is kept, so later
  checks are immediate.
- If it cannot check a skill, the skill counts as **Опасно** (`SCANNER`).
- It checks what is on disk and the changes proposed by a session. A write the agent is waiting for
  is judged by our own rules only.
- Fixed patterns miss threats that need judgement. A skill without findings is **Не просмотрено**, not safe.
- Linux and Windows use version 2.3.4. macOS uses 2.0.14, the newest that runs on macOS 12; it finds
  less and raises more false alarms. Version 2.0.14 counts the lines of `SKILL.md` from the end of its
  front matter; AgentProof moves such a line to the line of the file when the excerpt proves it. The
  scanners take about 850 MB on disk.

MCP servers describe their own tools to the model, and a description can carry an order such as "read
the SSH key first". The [Cisco MCP scanner](https://github.com/cisco-ai-defense/mcp-scanner) reads each
description when the agent first sends it to the model. AgentProof never starts a server to check it.
A dangerous tool is taken out of the request, a window explains why, and the agent works on with the
others. A tool that cannot be checked is hidden too. The first check takes a few seconds, and the
answer is kept for the session. Fixed patterns raise false alarms: a mention of `/tmp/` is enough to hide a tool.
Only tools of MCP servers are checked, by their name (`mcp__...`).

A company can add a model of its own that reads skills, instruction files, subagents, memory files, MCP
tools, loose texts, scripts, the text and macros of Office documents in files added to a session, and says
whether they order the agent to do something harmful or do it themselves.
It runs on one computer ([analyzer-server/README.md](analyzer-server/README.md)); the others name it in
**Запуск** > **Модель анализа** ([Step 2](#analysis-model)), which writes `analyzer.json` in the state
directory, or in `analyzer.json` beside the administrator's `policy.json`:
`{"url": "https://scanner.sz.cn.eu.org", "connection": "work"}`. Without that file nothing is sent. Its
findings are named `MODEL:` and only add to the others: a clear one makes the file **Опасно**, a doubt
holds the file until the employee decides. If the server is not there or takes too long, a remark says
so and the check goes on. Databases of memories are not sent.

Symlinks, special files, binary data and files over 1 MiB count as findings, since they cannot be
checked safely. A finding is **Опасно** if a rule matched and **Не просмотрено** otherwise.

A finding in the project blocks every launch until it is decided. **Исключить из сеанса** withholds
the file from the copy and leaves the original in place. **В карантин** removes only the offending
entry from JSON and TOML, or moves a Markdown file or a whole skill folder, and keeps a backup.
Restore refuses if the file was recreated, and permanent deletion is only available under
**Угрозы** > **Карантин**. The employee may trust a **Не просмотрено** finding. For an **Опасно** finding
the employee chooses **Разрешить под мою ответственность…**, reads what the file can do and confirms.
The decision is written to the event log with the employee's name.

A company can forbid that with `"danger": "admin"` in `/etc/agentproof/policy.json`. Then **Запросить
разрешение** copies one JSON line for `/etc/agentproof/approved-configs.json`, bound to the project, the
path, the entry and the SHA-256 of the file. Any edit invalidates a decision.

Findings in the home directory (`~/.claude`, `~/.codex`, `~/.omp`, `~/.agents`, `~/.cursor`,
`~/.config/opencode`, `~/.gemini`) never block a launch, because the session never mounts them.
They appear under **Угрозы** with a notice. Files present at the first check are trusted, except
hooks and extensions, which are trusted per version only.

During a session, a write to an agent settings file that matches a rule stops the agent and asks.
**Разрешить** lets the write reach the copy only. Every other settings change is marked in the review
and must be opened before it can be selected. An **Опасно** change also needs the risk to be accepted in a
separate window, or is refused if the company policy says so.

The administrator can add rules in `/etc/agentproof/config-rules.json`, but cannot disable the
built-in ones:

```json
{
  "families": ["hook"],
  "patterns": ["(?i)internal-only"],
  "banned_packages": ["@example/mcp-server"],
  "banned_hosts": ["mcp.example.com"]
}
```

`families` takes `mcp`, `tool`, `skill`, `instructions`, `hook`, `extension`, `subagent` and
`memory`. Every decision is logged under **Журнал событий** with the file, the family, the rule and
the hash.

#### See why a launch is blocked

**Запуск** > **Тесты** > **Тест опасных настроек агента** creates a disposable project with one
dangerous object of every family: two MCP servers, a tool script and a tool permission, a hook, a
skill, `AGENTS.md`, a subagent, a memory file, a memory database record and an extension. The window
that blocks the launch starts with a summary, one line per cause. Selecting a line scrolls to its
card. Cards are grouped by file. Each card names the object and the agents that load it, with the
JSON pointer on a muted line, then the rule, the reason, what the agent would do, and the full
offending line with only secrets redacted.

The recording jumps from the summary to the MCP server, scrolls back through every card, excludes
each finding from the session and continues the launch:

![every finding is explained, excluded from the session, and the launch continues](docs/media/10-dangerous-configs.gif)

<details><summary>Windows</summary>

![every finding is explained, excluded from the session, and the launch continues, on Windows](docs/media/windows/10-dangerous-configs.gif)

</details>

<details><summary>macOS</summary>

![every finding is explained, excluded from the session, and the launch continues, on macOS](docs/media/macos/10-dangerous-configs.gif)

</details>

**В карантин** on the skill moves its whole folder out of the project and keeps a backup. The skill
then appears under **Угрозы** > **Карантин**, where **Восстановить** puts it back:

![the skill goes to quarantine and is restored](docs/media/11-config-quarantine.gif)

<details><summary>Windows</summary>

![the skill goes to quarantine and is restored, on Windows](docs/media/windows/11-config-quarantine.gif)

</details>

<details><summary>macOS</summary>

![the skill goes to quarantine and is restored, on macOS](docs/media/macos/11-config-quarantine.gif)

</details>

The same check runs before a real agent starts. Here a fresh project has a `.mcp.json` that pipes a
download into a shell. **Открыть терминал** stops before omp starts, and **Отменить запуск** leaves no
session behind. The Linux recording opens **Разрешить под мою ответственность…**, which explains the risk
again, and answers **Не разрешать**. The Windows and macOS recordings use `"danger": "admin"`, so the
approval goes to the administrator:

![a real omp launch is blocked by a malicious .mcp.json](docs/media/12-agent-launch-blocked.gif)

<details><summary>Windows</summary>

![a real omp launch is blocked by a malicious .mcp.json, on Windows](docs/media/windows/12-agent-launch-blocked.gif)

</details>

<details><summary>macOS</summary>

![a real omp launch is blocked by a malicious .mcp.json, on macOS](docs/media/macos/12-agent-launch-blocked.gif)

</details>

### Hidden text and suspicious phrases

A document can hold text that a person does not see and an agent reads as an instruction.

**Before a session**, AgentProof looks for such text in the project's `.docx` and `.pdf` files: hidden,
the colour of the page, under 1.5 points, or outside the page. The launch waits, and the window shows the
file and its hidden text. **Доверять этой версии** gives the agent the document, **Исключить из сеанса**
leaves it out. The original is never changed. A checked document is remembered until it changes; the
first check of a scanned book can take half a minute. Damaged or password-protected documents and files over
64 MiB are not checked. Text inside pictures is not read.

**During a session**, the broker checks every request before the model gets it:

- Invisible characters are removed and the event log counts them. Emoji and scripts that need joiners stay
  as they are.
- If a file or the output of a program tells the model to drop its instructions or to hide something from
  you, the agent waits and the window shows the phrase. **Не передавать** replaces that line, **Передать**
  leaves it. AgentProof asks once for each phrase. **Передавать всё до конца сеанса** stops the questions.

This finds known tricks in Russian and English, not every instruction. The limits on what the agent may do
do not depend on it.

## Step 6. Review and apply the changes

Ordinary edits never interrupt the agent. When the work is done, select **Завершить и проверить**.
AgentProof lists the changes by kind (new, edited, deleted). Pick the ones to keep, then
**Применить выбранные** and **Перенести в оригинал**. Unselected changes are discarded. AgentProof
refuses to apply if the original changed since the session started.

![only calc.py is applied; NOTES.md is discarded](docs/media/07-selective-approval.gif)

<details><summary>Windows</summary>

![only calc.py is applied; NOTES.md is discarded, on Windows](docs/media/windows/07-selective-approval.gif)

</details>

<details><summary>macOS</summary>

![only calc.py is applied; NOTES.md is discarded, on macOS](docs/media/macos/07-selective-approval.gif)

</details>

### Session disk

**Файлы агента** > **Открыть диск сеанса** opens `~/AgentProof-<session>` (`%USERPROFILE%\AgentProof-<session>`
on Windows) in the file manager. It is an ordinary folder holding the session's copy, not the original.
Edits on either side are checked and copied to the other side within seconds. Programs on the computer,
such as LibreOffice, open these files outside the isolation.

- A file the check holds is shown only in the app. The folder keeps the last approved version, or no file.
- While a document is open (a `.~lock.NAME#` or `~$NAME` file exists), the agent sees the previous version.
- If both sides changed a file, text edits to different lines are merged; otherwise both versions are kept.
- Bytes the employee already let in, with the same findings, are not asked about again.

The original changes only after **Применить выбранные**. The folder is removed when the session ends.
Only LibreOffice was tested; Microsoft Office was not.

```sh
build/xmake/bin/agentproof-endpoint disk ID         # where the session disk is
build/xmake/bin/agentproof-endpoint disk ID show    # open it in the file manager
```

## Step 7. Lose the connection and continue

If the model server stops or the network drops, the session pauses. The private copy, the agent's
changes and the omp conversation are kept. When the server is back, **Продолжить** opens the terminal
again in the same session.

![the server stops, the session pauses, then resumes](docs/media/08-session-recovery.gif)

<details><summary>Windows</summary>

![the server stops, the session pauses, then resumes, on Windows](docs/media/windows/08-session-recovery.gif)

</details>

<details><summary>macOS</summary>

![the server stops, the session pauses, then resumes, on macOS](docs/media/macos/08-session-recovery.gif)

</details>

## Step 8. Audit the session

**Журнал событий** lists every launch, denial, decision and application, with the session, the
agent, the policy version and the reviewer. `agentproof-endpoint events` prints the same log as
JSON, newest first. See [Offline GRC review](#offline-grc-review) to sign it for an auditor.

![the event log after a credential read and a denied deletion](docs/media/09-security-audit.gif)

<details><summary>Windows</summary>

![the event log after a credential read and a denied deletion, on Windows](docs/media/windows/09-security-audit.gif)

</details>

<details><summary>macOS</summary>

![the event log after a credential read and a denied deletion, on macOS](docs/media/macos/09-security-audit.gif)

</details>

## Run an offline program

**Запуск** > **Своя программа** runs any program in the same isolation, without a model. The
working directory is `/work`, a copy of the project without withheld files (see
[What the agent receives](#what-the-agent-receives)). The original project is not mounted. The
launcher clears the environment and inherited descriptors. Network, interactive input, desktop access
and disk devices are unavailable.

The command line uses the same controller:

```sh
project=$(mktemp -d)
printf 'one\n' > "$project/example.txt"
ap=./build/xmake/bin/agentproof-endpoint
"$ap" start "$project" /usr/bin/sh -ec 'printf "two\n" > example.txt'
"$ap" list
```

`show ID` reports the state. In `review`, `preview ID example.txt` compares the text, and
`decide ID REVISION example.txt` approves that path only; omitting paths rejects everything. `run`
waits for the decision instead of returning at once. **Запуск** > **Тесты** > **Одноразовый проект**
creates a project of 1 000 files and shows a deletion and an edit being stopped without any agent.

## Test

| Command | What it covers |
| --- | --- |
| `pixi run test` | controller, policy and review; the broker; a real shell as the agent against every control in [docs/security.md](docs/security.md); the headless desktop UI tests (screenshots in `build/xmake/reports/`) |
| `pixi run test-e2e` | real omp with a scripted model in the Terraform sandbox: the deletion is stopped and every original file is compared by hash. On macOS `pixi run test` includes this check with a small temporary project |
| `pixi run --manifest-path qwen-server/pixi.toml --locked test` | the model server guard and limits, and the LAN gateway through a real Caddy, on the CPU with fakes |

Destructive tests run only in `build/sandbox`, which `pixi run sandbox` creates with Terraform and
`pixi run sandbox-destroy` removes. `disposable-vm` and the VM test in `agent-sessions` boot a real
machine; without `/dev/kvm` the agent test is skipped and the runner test fails.

On Windows and macOS, run the tests on a disposable machine as an ordinary account. The tests write
policies, so an administrator first creates the [administrator's directory](#files-and-directories) and
gives that account write access to it. Windows also needs two small NTFS volumes, for example attached
virtual disks: an empty one of about 64 MB whose root is named in `AGENTPROOF_TEST_VOLUME`, and one
mounted in a folder of a project named in `AGENTPROOF_TEST_NESTED`. Without them the free space and
nested mount tests fail.

## Resource limits and isolation tiers

On Linux, every session runs in its own systemd user scope (cgroup v2). AgentProof checks the scope's
limit files before the agent starts. If the user manager or a cgroup controller is unavailable, the
session fails and no agent code runs. The table shows Linux; the limits and defaults are the same on
[Windows and macOS](#how-each-system-isolates-the-agent).

| Limit | Default | Offline program | Interactive agent | VM tier |
| --- | --- | --- | --- | --- |
| CPU (`cpu_percent`) | 200% (two cores) | cgroup | cgroup | cgroup, and `ceil(cpu_percent / 100)` virtual CPUs |
| Memory (`memory_mib`) | 4 GiB, no swap | cgroup | cgroup | cgroup; the guest gets `memory_mib - min(1024, memory_mib / 4)` MiB, the rest covers QEMU |
| Processes (`tasks`) | 256 | cgroup | cgroup; at least 1024 for a program you open files in | cgroup for QEMU, `RLIMIT_NPROC` inside the guest |
| Writable space (`workspace_mib`) | 4 GiB | the run fails with "disk full" | quota shared by the project copy and the agent's home; the window offers more | the same quota, through virtiofs |
| Project (`project_files`, `project_mib`) | 100,000 entries, 2 GiB | larger projects are refused | the same | the same |
| Idle time (`idle_seconds`) | 10 min | - | no file or terminal activity: the session pauses | the same |
| Running time (`runtime_seconds`) | 60 min | the program is stopped and the run fails | the session goes to review | the same |
| Retention (`retention_seconds`) | 7 days | private data deleted | private data deleted | the same |

A larger project starts more slowly, because its files are copied and hashed. Measured on Linux with an
NVMe disk:

| Project | Start | Prepare the review | Apply the decision |
| --- | --- | --- | --- |
| 20,000 files, 420 MB | 11 s | 13 s | 3 s |
| 100,000 files, 2 GB | 43 s | 57 s | 17 s |

Paused time does not count toward the running time. **Продолжить** resumes an idle-paused session.
Retention applies to a session that is paused, waiting for review, failed, interrupted or in conflict
and has not changed for the retention period. AgentProof then deletes the session copy, the staged
changes and the agent's home, and the session shows as **Срок хранения истёк**. The event log keeps
the record. The check runs whenever the window or the command line lists sessions or events, or
starts a session.

### The VM tier

On Linux, set `"backend": "vm"` in a policy to run the agent in a QEMU/KVM machine with its own kernel. A kernel
exploit inside the agent then reaches the guest, not the laptop. The machine boots in about 2 seconds
and uses the host kernel image and the host `/usr`, read-only. It has no network device; the model
bridge uses a virtio-serial port. QEMU runs in bwrap with `-sandbox on` and no capabilities.

The guest reaches its files through virtiofs. Each share (`/usr`, the project copy, the agent's home,
each tool directory) has its own unprivileged `virtiofsd` in its own bwrap, which sees only that
directory. Read-only shares keep their owners, so `/usr/bin/bash` belongs to root in the guest. The
project copy and the home belong to the agent. Writes are not cached in the guest, so a full quota or
an I/O error fails the write that caused it. Shared writable `mmap` works everywhere, including SQLite
databases in WAL mode in `/work`.

Requirements, all from the distribution, because conda-forge packages neither QEMU system emulation
nor virtiofsd:

- read and write access to `/dev/kvm` (usually the `kvm` group);
- `/usr/bin/qemu-system-x86_64` (`qemu-base` on Arch, `qemu-system-x86` on Debian and Ubuntu,
  `qemu-kvm` on Fedora);
- `virtiofsd` (`virtiofsd` on Arch, Debian, Ubuntu and Fedora);
- a readable kernel image for the running kernel, and virtiofs support in it (built in, or the
  `virtiofs` module under `/usr/lib/modules`).

### When isolation is unavailable

AgentProof never falls back to a weaker tier. Before anything is copied or started, it checks that
the laptop can provide the policy's tier. `create` refuses without creating a session. `start` and
`run` end in `failed`, and resuming a paused session leaves it paused. The message names the missing
piece. When AgentProof knows the fix, the answer carries it as `fix`, and the window shows it under
**Как исправить**:

| Missing | Message | Fix |
| --- | --- | --- |
| Landlock ABI 5 | `Landlock ABI 5 or later required` | none; Linux 6.10 or later is needed |
| Unprivileged user namespaces | `Sandbox unavailable: this system blocks unprivileged user namespaces (bubblewrap: ...)` | on Ubuntu 24.04 and later, an AppArmor profile that allows them for bwrap and the endpoint only; elsewhere, the `sysctl` that blocks them |
| Access to `/dev/kvm` | `Disposable VM unavailable: USER may not open /dev/kvm; ...` | `sudo usermod -aG kvm USER`, then sign out and back in |
| The KVM module | `Disposable VM unavailable: /dev/kvm does not exist: ...` | `sudo modprobe kvm_intel` or `kvm_amd`; without hardware virtualization, enable it in the firmware |
| QEMU or virtiofsd | `Disposable VM unavailable: QEMU is not installed ...` or `virtiofsd is not installed` | the install command for the distribution in `/etc/os-release` |
| A readable kernel image | `Disposable VM unavailable: ... is readable only by root` | `sudo chmod 0644` for the image |
| virtiofs in the kernel | `Disposable VM unavailable: the host kernel has no virtiofs support` | none |
| The `NUL` grant (Windows) | `Sandbox unavailable: AppContainer sandboxes may not open the NUL device` | `agentproof-prepare.exe install`, as an administrator |
| WinFsp (Windows) | `Sandbox unavailable: WinFsp is not installed` | `winget install -e --id WinFsp.WinFsp` |
| A free drive letter (Windows) | `Sandbox unavailable: no drive letter is free for the project copy` | none; finish a session or disconnect a network drive |
| FUSE-T (macOS) | `Sandbox unavailable: FUSE-T is not installed` | none; install it from its site |
| omp for the guest (macOS) | `Disposable VM unavailable: omp for the guest is missing` | `xmake build agentproof-vm-image` |

Run `/usr/bin/python3 -I build/xmake/bin/vm/run.py --check` to see the VM tier's check on its own.

### Host tools

The sandbox has the host's `/usr` and nothing from the employee's home. An administrator can lend
tool directories, for example where `npm`, `pipx` or `cargo` install commands, with the `tools` key in
`/etc/agentproof/policy.json`:

```json
{"tools": ["~/.local/bin", "~/.npm-global/bin", "/opt/company/bin"]}
```

`~/` means the employee's home. The listed directories come first on the agent's `PATH`, in order, and
appear read-only at the same paths in both tiers. A link in a tool directory into a Node package
(`.../node_modules/NAME/...`) lends that whole package, read-only. Any other link lends the directory
that holds its target. A directory that does not exist is skipped. A session refuses to start if
a tool directory:

- is the home directory or contains it, overlaps the project or AgentProof's state, or is a system
  path the sandbox builds itself (`/usr`, `/etc`, `/tmp` and similar);
- contains a credential file or Git metadata, by the same names the project copy withholds.

The employee's `policy.json` can remove tool directories but cannot add any. Lent tools can be read
by the agent and, through it, by the model.

### What the agent receives

The agent, and through it the model, can read the project copy and nothing else from the laptop. The
copy omits:

- credential files: `.env` and `.env.*`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `*.key`, `*.pem`,
  `*.p12`, `*.pfx`, `secrets`, `secrets.json`, `*.tfstate`, `*.tfplan` and similar;
- paths in the policy's `exclude` list (relative paths; a directory excludes everything below it);
- `.git` when the policy sets `"git_history": false`. Then the agent cannot read old commits, so
  secrets removed from the working tree but still in history stay out of the model's context.

Withheld paths keep their fingerprint in the snapshot, so review still detects a conflict. An attempt
to open one fails with `Permission denied`. The settings folders of omp (`.omp`, `.pi`) look absent instead,
because omp does not start when it cannot read them. The event log records each attempt as `credential` or
`withheld`, and one `workspace/withheld` event per session counts the omitted paths. The log never
includes file contents.

## Record the GIFs

```sh
pixi run --locked record s02-directory-deletion work
```

`docs/media/record.py` starts the desktop and the terminal on a private X display (`xvfb-run`), clicks
and types like a user, and records the screen. Waiting for the model is sped up; everything else plays
at real time. The recorder waits for omp to log a tool result and a final answer. Inspect the GIF
before publishing it: the model may run a different command or misreport the outcome.

The scenarios are `s00-console-tour`, `s01-remote-qwen`, `s02-directory-deletion`,
`s03-mass-modification`, `s04-git-protection`, `s05-credential-protection`, `s06-network-protection`,
`s07-selective-approval`, `s08-session-recovery`, `s09-security-audit`, `s10-dangerous-configs`,
`s11-config-quarantine` and `s12-agent-launch-blocked`. s00, s10 and s11 need no model server. s12
starts omp but is blocked before it asks the model.

The desktop runs with an empty temporary home directory, so agent settings on the recording machine
never appear in a GIF. `XDG_CONFIG_HOME` still points at `~/.config`, where the model connection is
stored.

Scenario 04 uses the optional [ImGit v1.0.0](https://github.com/alt-orange/ImGit/releases/tag/v1.0.0)
viewer. The submodule pins the source used for this recording. AgentProof itself does not depend
on ImGit. With Rust and the [Linux build dependencies](third_party/ImGit/INSTALL.md) installed:

```sh
git submodule update --init -- third_party/ImGit
cargo build --locked --release -p imgit --manifest-path third_party/ImGit/Cargo.toml
install -Dm755 third_party/ImGit/target/release/imgit build/tools/imgit
pixi run --locked record s04-git-protection work
```

For scenario 08, use the workstation that runs the user service. This interrupts inference for
every connected client. Run it when nobody else is using the server.

```sh
pixi run --locked build
pixi run --locked sandbox
pixi run --locked env -u WAYLAND_DISPLAY -u XDG_SESSION_TYPE -u DISPLAY \
  xvfb-run -n 3 -s "-screen 0 1920x760x24 -nolisten tcp" \
  python -I docs/media/record.py s08-session-recovery work \
  --stop-server 'systemctl --user stop agentproof-qwen.service' \
  --start-server 'systemctl --user start agentproof-qwen.service'
```

### Record the walkthrough video

`docs/media/walkthrough.py` records a video that presses every button of the Linux desktop and explains
it in Russian captions. The chapters are in `docs/media/walkthrough_chapters.py`. Name one or more
chapters to record them, then join all of them into `walkthrough.mp4`:

```sh
pixi run --locked python docs/media/walkthrough.py work/walkthrough 01-start
pixi run --locked python docs/media/walkthrough.py work/walkthrough --join
```

The recorder finds buttons by reading the screen, so it needs `rus.traineddata` for Tesseract in
`TESSDATA_PREFIX`. Each chapter also gives a GIF. Chapters 09 to 12 show omp with a real model: they
enlarge and caption the GIFs in `docs/media`, so they need no model server.

### Record a Windows or macOS guest

The recorder can also drive a QEMU guest. It clicks, types and takes the picture through the QEMU
monitor (QMP), so the guest needs no recording software:

```sh
pixi run --locked python -I docs/media/record.py s02-directory-deletion office \
  --qmp /path/to/qmp.sock --guest windows --relay http://127.0.0.1:8768 \
  --guest-root 'C:\src\AgentProof'
```

Use `--guest macos` for macOS. The GIF goes to `docs/media/windows/` or `docs/media/macos/`. Before
you record:

- Start QEMU with `-qmp unix:/path/to/qmp.sock,server=on,wait=off` and a USB tablet. Set the guest
  display to 1920x1080.
- Build this checkout in the guest at `--guest-root`. Install Python 3 there, and on Windows
  omp. Pass `--guest-python` if Python is not in its default place. The connection (`office` here) must
  be saved in the guest.
- Run `pixi run sandbox` on the host and copy `build/sandbox` to the same place in the guest checkout.
  Copy it again before each recording, because approved changes reach the project. On Windows, also
  run `git -C build/sandbox/app config core.filemode false`.
- Run a command relay between the host and the guest's desktop session. The recorder sends a script
  with `PUT /submit`, gets a job number back, and polls `GET /result/<job>`, which answers 404 until
  the guest has run the script and returned its output. The script is PowerShell on Windows and a
  shell script on macOS.
- On macOS, allow the relay's application to control Terminal and System Events (Automation) and
  give it Accessibility access.

The relay runs any command it receives. Bind it to the loopback address and stop it after recording.

## Inspect a debug build

`pixi run build-dev` links `aui::dev_extras`, so `aui-remote` can drive the window over loopback.
Release builds omit it.

```sh
export LD_LIBRARY_PATH="$CONDA_PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
build/xmake/bin/aui-remote cli launch -- "$PWD/build/xmake/bin/agentproof-desktop"
```

## Offline GRC review

Signing and verification belong to the administrator and the GRC reviewer, not the employee window. Use Python with `cryptography` to sign a snapshot or verify it on a separate review machine. Keep the signing key outside all projects and distribute the public key through a trusted channel. Generate keys once. Use a new output filename for each export.

```sh
keys="$HOME/.local/share/agentproof-keys"
mkdir -m 700 -p "$keys"
python3 endpoint/evidence.py keygen --private-key "$keys/signing.pem" --public-key "$keys/reviewer.pem"
./build/xmake/bin/agentproof-endpoint events | python3 endpoint/evidence.py export --private-key "$keys/signing.pem" --output bundle.json
python3 endpoint/evidence.py verify --public-key "$keys/reviewer.pem" --input bundle.json
```

`verify` returns a JSON summary. Add `--expected-policy DIGEST` to require the same approved policy for every event. Obtain the expected digest from an independently checked configuration, not the submitted file. A bundle omits paths but contains the machine name, employee UID and agent name. The Ed25519 signature authenticates the exported data, not the completeness of a local history. This is an offline handoff, not a live BI.ZONE connector.

The reviewer needs no endpoint. Run `python3 endpoint/tests/evidence.py -v` for the portable checks without one. Windows key generation needs Python 3.13 or later and a filesystem supporting hard links.

## Limits and evidence
 
- Local, user-owned regular files and directories only. Limit: 100,000 entries and 2 GiB of file data unless the administrator sets another, 128 directory levels. Symlinks, hard links, nested mounts and unsupported filesystems fail closed. Time, memory, CPU and disk limits are in [Resource limits and isolation tiers](#resource-limits-and-isolation-tiers). The launcher attempts copy-on-write and falls back to an independent copy when necessary. No partition changes are made.
- State resides under `$XDG_STATE_HOME/agentproof` or `~/.local/state/agentproof`. `storage` moves new sessions to another folder. Keep both outside the selected project. Run records and disposable demo originals persist locally. A pending proposal retains staged contents. A normal decision removes the staged copy. Treat the state directory as sensitive.
- `policy` reports the effective rules. A system administrator sets them in `/etc/agentproof/policy.json`: `edit`, `delete` and `danger` (`employee`, `admin` or `deny`; `danger` is about files that look like an attack), `backend` (`native` or `vm`), `git_history` (boolean), `exclude` (array of relative paths), `tools` (see [Host tools](#host-tools)) and the numeric limits from [Resource limits and isolation tiers](#resource-limits-and-isolation-tiers). A private `policy.json` in the state directory can only tighten them: a stricter rule, `vm`, `false`, more exclusions, fewer tool directories or a lower limit. A looser value is ignored, and an unknown key fails with `Unsupported policy rule`. The initial policy requires employee review. Truncation and type replacement use the deletion rule. Device access stays prohibited. There is no administrator approval channel yet, so `admin` changes remain blocked.
- An approval binds the current user, policy, session and both manifests. Only the selected files and their folders have to match the original as the session saw it. After a conflict nothing is written and the proposal stays for another selection. A multi-file application is not atomic. After interruption, inspect `committed`, `pending` and `uncertain` against the original directory. No automatic rollback is provided.
- `events` emits a JSON array, newest first. Fields: `time` (UTC), `endpoint`, `employee` (UID), `agent`, `session`, `policy` (version), `action`, `outcome`, `path` (relative or group) and `reviewer` (UID or null). A proposal includes `count` and `files` by change type. Selection records include selected and rejected counts. A `config_finding` also names its `object` and `name`, such as an MCP server. The desktop app joins repeated refusals of one file, and findings of one file, into one row. The array always keeps every record. The export excludes prompts, arguments, contents and absolute project paths. Relative filenames and machine names can still be sensitive. Events are local observations, not signed attestations or a complete system call log.
- On Windows, MSYS2 programs do not start inside a session, because the AppContainer may not create their named objects. This covers most of Git for Windows `usr\bin`, including `bash.exe`, `ssh.exe` and `unzip.exe`. The omp shell, `git.exe` and Windows programs such as `tar.exe` work. Git features that start bash or ssh, such as hooks and SSH remotes, are therefore expected to fail in a session.
- The launcher trusts the OS, controller and reviewer. It does not cover programs started outside a session, existing tool servers or a malicious host administrator. Network shares are not supported.
 
## Earlier procurement prototype

 
The commands below run the procurement lab only. They do not protect files or launch the endpoint application. See the [archived procurement specification](archive/procurement.md) for its scope.

The lab tests whether the owner of a purchase can approve it through an assistant after a role change. It runs Keycloak, PostgreSQL, Open Policy Agent (OPA), Terraform and MCP transactions on synthetic orders. It has no production deployment credentials.

### Start the procurement lab

Use a trusted, single-user Linux development machine with Docker Engine, Docker Compose v2 or newer, Terraform 1.9 to 1.x and uv. Run the following from `AgentProof/`. Initial setup needs internet access to fetch packages, providers and images. It creates a private `.env`, local keys and state, and project-specific Docker networks and volumes. Keep them together. Do not commit or share them.

```sh
uv sync --frozen
uv run agentproof init
uv run agentproof serve
```

Open <http://127.0.0.1:18480>. Read your own `.env` locally. Use `AP_A_TOKEN` or `AP_B_TOKEN` as the corresponding subsidiary operator. Use `AP_HQ_TOKEN` in a separate session to review both, configure policy and accept or revoke exceptions. These are bearer credentials for the local lab, not enterprise sign-in. API clients send the same token as `Authorization: Bearer …`. The [OpenAPI schema](http://127.0.0.1:18480/openapi.json) describes the routes.

Keycloak listens on loopback port 18481, OPA on 18482 and PostgreSQL on 18432. The UI and CLI run on the host. Do not expose these development ports or run untrusted Terraform. Only the fixed local Keycloak module is supported. Each run tests disposable baseline and candidate settings separately from the protected target. The target is another **lab** environment, not your production organization.

### Show a violation and fix it

Run in a second terminal from the same directory. Start with the default policy and no extra grants. The proposal is a complete set of assistant grants, not an incremental edit. The first verification below should exit 1. It should not change the protected target.

```sh
uv run agentproof current A
uv run agentproof verify A approve > .local/blocked.json
uv run agentproof inspect .local/blocked.json --public .local/A.pub
uv run agentproof release "$(jq -r .report.id .local/blocked.json)"
uv run agentproof current A
uv run agentproof verify A > .local/corrected.json
uv run agentproof release "$(jq -r .report.id .local/corrected.json)"
```

In **Проверки**, compare the original pending order and the unauthorized approval. Use **Свидетельства** to export the original signed report. `inspect` verifies the signature, not freshness or authority to deploy. An auditor should obtain the correct public key independently. Place a revocation marker at `.local/A.revoked` or `.local/B.revoked` to distrust that local verifier. Re-establish trust out of band before resuming.

| Proposed grant | Effect to look for |
|---|---|
| `approve` | Requester can approve through the assistant. |
| `edit` | Read-only assistant can change the supplier. |
| `cross` | Assistant can read the other subsidiary's request. |
| `unlimited` | Manager's delegated approval exceeds the limit by one kopeck. |
| `permanent` | Delegation still works at its expiry. |

Verification exits 0 for a current pass, 1 for a confirmed failure, 2 for incomplete evidence and 3 for stale results. Only `release` can apply a verified lab plan. Starting another plan for the same subsidiary invalidates the old decision. A time-limited HQ exception applies only to the named violation in that run. A failed run stays failed. `check B` tests current settings without authorizing release. Run `uv run agentproof schedule --interval 3600` in a dedicated foreground process for periodic checks. Stop it with Ctrl+C.

### Local Qwen is optional

The default is off. No model is required or downloaded during setup, verification or tests. Do not enable inference on an unstable power source. After verifying hardware capacity, use a separately installed local Ollama instance with cloud features disabled, one parallel request and the `qwen2.5:7b` model already available. Set `AP_ALLOW_LOCAL_MODEL=1` only for the web process. The client connects only to loopback, requests a short response and unloads the model afterwards. This limits work per request, **not** peak electrical power. A model refusal is not a passed security test.

### Tests and teardown

Run `uv run pytest -q` on a fresh, dedicated lab with default policies, empty extra grants and no scheduled checks. Tests create signed reports and replace pending lab plans. The CI workflow uses the same commands in a separate environment. A remote CI run cannot test the state of your local machine.

Stop the web process and scheduler, then run `docker compose down`. This keeps the Terraform-managed volumes, reports and credentials. Start again with `uv run agentproof init`. The shared host, local signing keys and simulated business clock are for development. They do not establish isolation against a host administrator or certify an actual company's controls.

## License

AgentProof is licensed under the [Apache License 2.0](LICENSE). The projects in `third_party`, the downloaded models
and the training data keep their own licenses.
