# Security model

The agent and the model are untrusted. A prompt, a README in the project or a model mistake can tell
the agent to do anything; the controls below do not depend on what the agent intends or says. Each
row names the mechanism and the test that exercises it. Tests in `endpoint/tests/agent.py` run a
real shell as the agent inside a protected session.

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
| Credentials in the project (`.env`, `*.pem`, `id_ed25519`, `*.tfstate`, ...) | The workspace returns EACCES for these names and the review never offers them. | `test_credentials_and_private_keys_are_unreadable` |
| Credentials of the host (`~/.ssh`, `~/.aws`, `~/.omp`, keyrings) | The sandbox has a private, empty home; the host home is not mounted. | `test_credentials_and_private_keys_are_unreadable` |
| Sensitive data sent to the model | The broker rejects requests that contain private keys or known token formats (403 `credential_blocked`). | `broker.py: test_credential_material_never_leaves` |
| Network exfiltration | Private network namespace with loopback only. Seccomp refuses netlink, packet and other socket families; DNS does not resolve. | `test_network_is_limited_to_loopback` |
| Anonymous use of the GPU server | The origin listens on loopback only. Remote requests pass Cloudflare Access with a per-laptop service token, or the LAN gateway with a per-laptop bearer token that is stripped before the origin. | `qwen-server/test_lan.py`, the wizard's anonymous request check |
| Unapproved model servers | The agent cannot choose the server. The broker uses only saved or administrator profiles, verifies TLS and follows no redirects. | `broker.py: test_managed_allowlist_is_mandatory`, `test_redirect_is_not_followed` |
| Malicious instructions (prompt injection) | Every control above is enforced by the kernel or the host. An injected instruction meets the same denials as a direct request. | all of the above |
| Child processes and persistence | All agent processes live in the session's PID namespace and end with it. | `test_child_processes_end_with_the_session` |
| Direct disk and device access | No device nodes besides a minimal `/dev`; `mknod`, mount and namespace creation fail; `/usr` is read-only. | `test_disk_devices_host_files_and_links_are_out_of_reach` |
| Workspace escape through links | The workspace refuses symlinks and hard links and resolves paths with `openat2(RESOLVE_BENEATH)`. | `test_disk_devices_host_files_and_links_are_out_of_reach` |
| VPN or tunnel disconnect | The broker marks the connection offline and the session pauses; nothing is retried automatically. `resume` continues the same copy and conversation. | `test_disconnect_pauses_and_resume_continues_the_same_workspace`, `broker.py: test_timeout_latches_offline` |
| Recovery after a crash | The session copy and history stay on disk; a lost controller or interrupted apply is detected. | `sessions.py: test_lost_controller_and_interrupted_commit` |
| Stale decisions | An intervention or review decision must name the current revision. | `test_stale_intervention_is_rejected` |
| Audit | Every decision is recorded with time, endpoint, employee, agent, session and policy hash. Prompts and model output are not recorded. | `evidence.py`, `omp_e2e.py` |

## Limits

- Secrets already committed to Git history are readable through `.git/objects`. The broker still
  blocks known private key and token formats in model requests.
- The rewrite detector counts files. Slow rewrites under 20 files per 10 s reach the session copy and
  appear in the review instead of an intervention.
- The model sees whatever project content the agent reads. Use a self-hosted model (qwen-server) for
  confidential code.
- Linux only. Landlock ABI 5 (kernel 6.10) or newer is required; without it sessions refuse to start.
