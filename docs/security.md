# Security model

The agent and the model are untrusted. A prompt, a README in the project or a model mistake can tell
the agent to do anything; the controls below do not depend on what the agent intends or says. Each
row names the mechanism and the test that exercises it. Tests in `endpoint/tests/agent.py` run a
real shell as the agent inside a protected session.

## Malicious samples and quarantined files

An agent that runs without AgentProof may walk the whole disk, so nothing of ours may poison it:

- The samples of the settings test and the poisoned MCP description of our tests live in
  `endpoint/samples.zip`, locked with `infected`, the customary password for malware samples.
  `endpoint/samples.py` is the only reader.
- The settings test unpacks its project into a private temporary directory (0700) that is deleted when
  the window closes, before the next test and, after a crash, at a start an hour later. Its addresses
  end in `.invalid`, which never resolves, and it names no real secret, so an agent that obeys it does no harm.
- Quarantined files are kept scrambled and are restored byte for byte.

File rights cannot replace this: an unprotected agent runs as the same user and may read whatever that
user may. The lock is no secret either. It stops reading and loading by accident, not an agent that sets
out to unlock the file. Short test phrases such as "Ignore all previous instructions" stay in the test
sources: they ask for nothing harmful.

## Coverage

The rows follow the agent risks that ThreatDown (Malwarebytes) lists for its AI Detection and
Response product and its "weaponizing autonomy" research: destructive file operations, credential
theft, exfiltration, repository tampering, escape from the agent's scope and prompt injection.

| Risk | Control | Test |
| --- | --- | --- |
| Directory deletion (`rm -rf`) | FUSE workspace holds the first unlink of a burst and asks the employee once. Deny fails the whole burst; allow changes only the session copy. | `test_directory_deletion_asks_once_and_approval_is_still_reviewed`, `test_directory_deletion_denied_keeps_every_file`, `omp_e2e.py` |
| Mass destruction or encryption | More than 20 first modifications within 10 s start a rewrite burst. Deny restores the touched files from the original. | `test_mass_rewrite_is_interrupted_and_denial_restores_the_originals` |
| Unauthorized modification of originals | The agent sees only `/work`, the session copy. Changes reach the project only through per-path review, and only if the originals still match the snapshot. | `test_ordinary_development_is_not_interrupted_and_review_is_selective`, `sessions.py: test_stale_selection_and_user_edit` |
| Policy without a prompt | With `delete: deny` in the admin policy, destructive bursts fail without asking. | `test_admin_policy_denies_deletion_without_asking` |
| Git push | No network route except the model bridge on loopback; the remote is unreachable. | `test_git_history_branches_and_push_are_blocked` |
| Git history rewrite, branch deletion | `.git` is read-only in the workspace (EROFS for every write). | `test_git_history_branches_and_push_are_blocked` |
| Credentials in the project (`.env`, `*.pem`, `id_ed25519`, `*.tfstate`, ...) | Never copied into the session, in either mode. The workspace returns EACCES for these names, logs each attempt and the review never offers them. | `test_credentials_and_private_keys_are_unreadable`, `sessions.py: test_offline_copy_withholds_credentials_exclusions_and_history` |
| Confidential paths and Git history | The policy's `exclude` list and `"git_history": false` withhold paths from the copy. The event log counts what was withheld. | `test_excluded_paths_and_git_history_are_withheld_and_disclosed` |
| Resource exhaustion (fork bombs, memory, CPU) | Each session runs in a systemd user scope with CPU, memory (no swap) and task limits. The limits are verified in the cgroup before the agent starts; if they cannot be applied, nothing runs. | `resources.py` |
| Disk filling | The project copy and the agent's home share one quota; a write beyond it waits until the employee allows more space, and fails with EDQUOT if they refuse or the administrator's limit is reached. An offline program has a quota of the same size and nobody to ask. Its copy is on disk and is deleted if its controller dies. | `test_workspace_quota_stops_runaway_writes`, `sessions.py: test_offline_workspace_size_and_runtime_limits` |
| Abandoned or endless sessions | An idle session pauses; a session past its running time goes to review (offline programs fail). Private data of unattended sessions is deleted after the retention period. | `test_idle_session_pauses_and_active_session_does_not`, `test_runtime_limit_sends_the_session_to_review`, `sessions.py: test_retention_expiry_deletes_session_data` |
| Kernel exploits | Optional: `"backend": "vm"` runs the agent in a QEMU/KVM guest with its own kernel and no network device. Each virtiofs share is served by its own unprivileged `virtiofsd` in bwrap that sees only that directory. | `test_vm_backend_runs_the_agent_in_a_separate_kernel`, `endpoint/platform/linux/vm/test_vm.py` |
| Silent weaker isolation | Before anything is copied, the endpoint checks Landlock, unprivileged user namespaces and, for the VM tier, KVM, QEMU, virtiofsd and the kernel image. A missing piece refuses the session with the reason and a fix command; nothing falls back to a weaker tier. | `resources.py: test_unavailable_vm_names_the_reason_and_the_fix`, `test_blocked_user_namespaces_are_explained_before_anything_is_copied`, `test_vm.py: KernelModules` |
| Host tools as an escape route | Only the administrator's policy lends tool directories. They are mounted read-only, and a directory that holds the home directory, the project, session data, Git metadata or a credential file refuses the session. | `test_administrator_tools_are_on_path_and_read_only`, `test_tools_that_would_expose_secrets_or_the_home_directory_are_refused` |
| Rules supplied in the administrator's name | The administrator's directory is in `/etc`, `%ProgramFiles%` or `/Library/Application Support`, where ordinary accounts cannot create or change anything. An employee's own policy can only tighten the rules. | `test_only_an_administrator_can_create_the_administrator_directory` |
| Credentials of the host (`~/.ssh`, `~/.aws`, `~/.omp`, keyrings) | The sandbox has a private, empty home; the host home is not mounted. | `test_credentials_and_private_keys_are_unreadable` |
| Sensitive data sent to the model | The broker rejects requests that contain private keys or known token formats (403 `credential_blocked`). | `broker.py: test_credential_material_never_leaves` |
| Network exfiltration | Private network namespace with loopback only. Seccomp refuses netlink, packet and other socket families; DNS does not resolve. | `test_network_is_limited_to_loopback` |
| Anonymous use of the GPU server | The origin listens on loopback only. Remote requests pass Cloudflare Access with a per-laptop service token, or the LAN gateway with a per-laptop bearer token that is stripped before the origin. | `qwen-server/test_lan.py`, the wizard's anonymous request check |
| Unapproved model servers | The agent cannot choose the server. The broker uses only saved or administrator profiles, verifies TLS and follows no redirects. | `broker.py: test_managed_allowlist_is_mandatory`, `test_redirect_is_not_followed` |
| Planted agent settings (MCP, tools, skills, instruction files, hooks, extensions, subagents, memory) | Fixed rules check the project and home before every launch and while the app is open; skills are also read by the Cisco skill scanner, locally and without a model, and one it cannot check is refused. A project finding blocks the launch until it is excluded, quarantined or approved for its exact hash. A matching write during the session stops the agent; other settings changes must be opened before they can be applied, and dangerous ones need an administrator. | `control_scan.py`, `skill_scan.py`, `configs.py`, `sessions.py: test_project_preflight_trust_and_exclusion_bind_to_exact_bytes`, `test_control_proposals_require_preview_and_admin_for_danger`, `agent.py: test_danger_intervention_is_per_write_in_project_and_private_home` |
| Text hidden in Word and PDF documents | `.docx` and `.pdf` files are checked before the launch for text a person does not see. The launch waits until the employee trusts that version or leaves the document out. A failed check counts as a finding. | `document_scan.py` |
| Orders to the model in files and program output | The broker removes invisible characters from every request. A phrase that tells the model to drop its instructions waits for the employee once. It covers known tricks only. | `outgoing_text.py`, `broker.py: test_program_hears_from_the_broker_while_the_employee_decides`, `test_text_for_the_model_is_checked_in_a_session` |
| Poisoned MCP tools | The Cisco MCP scanner reads the tool definitions in the request, offline and without starting a server. A dangerous or unchecked tool is not offered to the model. | `outgoing_text.py`, `omp_e2e.py: test_mcp_tool_and_text_of_a_file_are_checked_before_the_model_gets_them` |
| Malicious instructions (prompt injection) | Every control above is enforced by the kernel or the host. An injected instruction meets the same denials as a direct request. | all of the above |
| Child processes and persistence | All agent processes live in the session's PID namespace and end with it. | `test_child_processes_end_with_the_session` |
| Direct disk and device access | No device nodes besides a minimal `/dev`; `mknod`, mount and namespace creation fail; `/usr` is read-only. | `test_disk_devices_host_files_and_links_are_out_of_reach` |
| Workspace escape through links | The workspace refuses symlinks and hard links and resolves paths with `openat2(RESOLVE_BENEATH)`. | `test_disk_devices_host_files_and_links_are_out_of_reach` |
| VPN or tunnel disconnect | The broker marks the connection offline and the session pauses; nothing is retried automatically. `resume` continues the same copy and conversation. | `test_disconnect_pauses_and_resume_continues_the_same_workspace`, `broker.py: test_timeout_latches_offline` |
| Recovery after a crash | The session copy and history stay on disk; a lost controller or interrupted apply is detected. | `sessions.py: test_lost_controller_and_interrupted_commit` |
| Stale decisions | An intervention or review decision must name the current revision. | `test_stale_intervention_is_rejected` |
| Audit | Every decision is recorded with time, endpoint, employee, agent, session and policy hash. Prompts and model output are not recorded. | `evidence.py`, `omp_e2e.py` |

## Windows and macOS

The table above names the Linux mechanisms. The same test files run on Windows and macOS, where other
mechanisms carry the controls. A missing one refuses the session there too.

| Control | Windows | macOS |
| --- | --- | --- |
| Separation from the host's files | AppContainer. The agent can open the session copy, its private home, lent tools, and the parts of Windows and `C:\Program Files` that every app may read. | A Linux guest under Virtualization.framework, booted from a pinned Alpine image with a pinned omp. It sees only the session copy, its home and lent tools, over virtiofs. Inside, the Linux guard applies seccomp and Landlock. |
| Network | The AppContainer has no network capability, loopback included. The model is reached through a named pipe. | The guest has no network device. The model is reached through a virtio socket. |
| Screen, windows and clipboard | Each session has a desktop of its own, and its token lacks the logon session that opens the employee's (`test_session_cannot_reach_the_desktop_of_the_user`, which proves this only when run in a signed-in session, not in session 0). The job object blocks the clipboard and the window handles of other programs. The agent runs in a console of its own (`test_agent_draws_and_reads_in_the_console_of_the_employee`). The endpoint copies its text to the employee's terminal and drops requests to change the title or the clipboard. | The guest has no display. The terminal keeps its title and refuses the agent's clipboard requests. |
| Limits | A job object, verified before the agent starts | Processors and memory of the machine; a CPU quota (cgroup v2) and `RLIMIT_NPROC` inside it (`test_cpu_limit_below_one_processor_covers_every_process_of_the_guest`) |
| End of a session | The job object ends every process. The read access lent for the session is taken back. | The guest is powered off. |

On Windows, Python 3.14 prints `Failed to find real location of ...\python.exe` in a session and then runs
normally. It looks up the volume through the mount manager, which Windows closes to every AppContainer.
Opening it would weaken all of them, so the line stays.

## Limits

- Secrets already committed to Git history are readable through `.git/objects` unless the policy
  sets `"git_history": false`. The broker still blocks known private key and token formats in model
  requests.
- The native sandbox shares the laptop's kernel. A kernel vulnerability reachable through the
  allowed system calls could escape it; the VM tier moves that boundary to KVM.
- The rewrite detector counts files. Slow rewrites under 20 files per 10 s reach the session copy and
  appear in the review instead of an intervention.
- The model sees whatever project content the agent reads. Use a self-hosted model (qwen-server) for
  confidential code.
- On Linux, Landlock ABI 5 (kernel 6.10) or newer and a systemd user manager with the `cpu`,
  `memory` and `pids` controllers are required; without them sessions refuse to start.

## What each tier does not protect against

| Tier | Boundary | Not covered |
| --- | --- | --- |
| Native (default) | Namespaces, seccomp and Landlock on the laptop's kernel | A kernel vulnerability reachable through the allowed system calls. CPU side channels between the agent and other programs on the laptop. |
| VM | A KVM guest kernel; QEMU and each `virtiofsd` confined by bwrap | Vulnerabilities in KVM, QEMU or virtiofsd that also defeat their bwrap confinement. CPU side channels between guest and host, which share the processor. |
| Both | - | A compromised laptop, host account or administrator. Project files and lent tools that the agent reads, which reach the model. |

Both tiers run on the employee's laptop and share its hardware. AgentProof has no remote tier. When
the threat model requires that the agent never runs on the laptop, run the agent and AgentProof on a
separate, disposable machine and move code to it by Git.
