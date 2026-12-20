# AgentProof Endpoint Protection: protect original files from AI agents

Authoritative product specification for the 2027-2028 GRC extension. Intended issue label: `ready-for-agent`. The first deliverable is a Linux desktop application. The existing procurement lab is a separate prototype.

## Problem Statement

An employee asks a coding assistant to clean up build files. The assistant starts a child process that deletes the entire project. The employee could have deleted those files by hand, but they never gave the assistant permission to do so. A warning after the operation arrives too late.

Hundreds of employees can use one corporate Qwen server. The model may suggest a command there while a tool executes it on an employee's workstation or a separate server. Protecting only the inference server leaves the machine that changes the files exposed. Even an agent confined to one project can destroy everything inside that project if it can write directly to the originals.

The employee needs to keep useful edits without accepting accidental damage. The security team needs to distinguish a denied operation from a change made in isolation and from an approved change to real files. A governance, risk and compliance (GRC) system can use that distinction to show what the control prevented.

## Solution

The employee opens AgentProof, selects an agent and a local project, and starts a protected session. The agent and its children work in a private workspace. The employee can still use their usual editor on the original project. The session needs no new partition, disk resizing or permission to administer storage.

If the assistant deletes 1,000 files from its workspace, the employee sees **«Предложено удаление 1 000 файлов. Исходные файлы не изменены.»** They can reject the deletion. If the assistant tries to change the original directory directly, the operating system denies the operation. The interface must distinguish these outcomes: a successful deletion in a copy is not a kernel denial.

Only a trusted review operation can apply selected changes to the originals. Closing the window does not lift restrictions. If AgentProof cannot establish protection, it refuses to start the agent and explains why.

## User Stories

1. As an employee, I want to launch my usual coding agent from AgentProof, so that I can work with the company's Qwen server without giving the agent all my filesystem rights.
2. As an employee, I want to see the selected project and executable before launch, so that I can catch a mistaken selection.
3. As an employee, I want to know which sessions are protected, so that I do not mistake an independently started assistant for a protected one.
4. As an employee, I want to run a session without repartitioning a disk, so that I can work on a managed computer with ordinary user rights.
5. As an employee, I want my own editor to retain its usual access, so that I can keep working while an agent proposes changes.
6. As a developer, I want the assistant to create, build, edit and remove files inside its workspace, so that real development tasks still work.
7. As a developer, I want programs started by the agent to inherit its restrictions, so that a cleanup script cannot delete the original project.
8. As a developer, I want unrelated folders and storage devices kept out of reach, so that choosing the wrong target cannot damage another project or a drive.
9. As an employee, I want overwrites, empty files, moves and directory replacements included in review, so that data loss cannot hide behind a harmless-looking edit.
10. As an employee, I want to review a folder deletion as one expandable group with an accurate count, so that I can reject it without dismissing 1,000 prompts.
11. As an employee, I want to inspect meaningful differences before approving a change, so that I can see what will replace my work.
12. As an employee, I want to approve selected edits and reject the rest, so that I can keep a useful fix without accepting unrelated deletions.
13. As an employee, I want my newer edits preserved when a proposal is stale, so that an old review cannot overwrite work I just saved.
14. As an employee, I want to dismiss the window or lose the desktop session safely, so that protection does not depend on a visible dialog.
15. As an employee, I want to stop a session and discard its pending changes, so that a mistaken task can end without touching my originals.
16. As an employee, I want Russian status messages that name the operation, affected project and outcome, so that I know whether any real file changed.
17. As an administrator, I want corporate rules to distinguish employee approval, administrator approval and prohibition, so that employees cannot authorize actions beyond their responsibility.
18. As an administrator, I want raw drive access and changes to protected system locations prohibited even after a prompt, so that a mistaken click cannot authorize them.
19. As a security engineer, I want separate workspaces for concurrent sessions and users, so that one colleague's agent cannot inspect or approve another's work.
20. As a tool server operator, I want protection at the point where tools execute, so that a shared model does not turn into a shared filesystem identity.
21. As a security reviewer, I want events tied to the operator, agent, session and decision, so that I can explain the outcome without reading private prompts or source files.
22. As a GRC integrator, I want a documented event format with stable outcomes, so that an existing system can consume evidence without controlling the endpoint.
23. As a support engineer, I want explicit errors for insufficient space and unsupported isolation, so that I can fix the machine without an unprotected fallback.
24. As a reviewing developer, I want to choose a disposable target and independently compare its contents, so that I can verify the claim without trusting the AgentProof interface.
25. As a platform engineer, I want the same protection tests on Linux, Windows and macOS, so that a platform is supported only when it demonstrates the promised behavior.

## Implementation Decisions

### Where protection applies

- Protect a **session** created by the AgentProof launcher, including its descendants. Record the authenticated operating system user, selected executable, project, effective policy and session identity. Process names, model names and text in a prompt do not establish identity.
- Apply restrictions before any agent code runs. Do not attach after launch. An independently started agent, an existing background process or a remote tool server is outside that session. Show that limit explicitly. Do not display a machine-wide green status based on one successful launch.
- Deploy enforcement wherever tools run. For a shared server, bind each protected job to an authenticated employee and an isolated workspace. A shared Qwen credential is insufficient. If an external tool would perform writes outside the protected session, deny that route in the first release. An inference connection does not confer tool execution rights.
- The first implementation protects against unintended actions by an unprivileged agent. The operating system, launcher and review process are trusted. A compromised administrator, kernel or trusted reviewer is outside this guarantee.

### Three deliverables

1. **Protection engine.** A native C++20 module owns launch, confinement, workspace lifetime, policy evaluation, review and application of changes. Its public session interface is the sole authority for decisions. The agent cannot call the approval interface or inherit a writable handle to the original project.
2. **Desktop application.** Build with CMake and AUI. Use a quiet enterprise endpoint layout inspired by Kaspersky Endpoint Security, with original assets. Show protection status, active agents, pending changes, event history and policy settings. Default to Russian, keep translatable strings separate and use English technical identifiers. Notify only when user action is needed or protection fails.
3. **Disposable demonstration.** Launch a deterministic local workload through the same public interface as a real agent. It must start real child processes and perform real file operations. No model, GPU, network, production files or procurement infrastructure is required.

### Linux enforcement and workspace

- Use Linux Landlock for inherited filesystem restrictions. Check the running kernel's supported rights at launch. Use additional OS isolation where required for process separation, device access, inherited handles and access to privileged helpers. Landlock alone does not provide an approval dialog or a complete operation log.
- Give the protected workload only the runtime resources and project data it needs. Keep originals outside its writable view. Exclude raw block devices, system configuration, other users' data, other sessions and host control interfaces. An unavailable required control means launch fails before the workload starts.
- Create a private workspace from the selected local project. Prefer a filesystem clone that separates writes through copy-on-write. Otherwise use an independent copy after checking available space. Do not use hard links to originals. Limit workspace growth and stop safely on storage failure. No drive shrinking, resizing or formatting is part of setup.
- Reject unsupported file types, links or nested mounts rather than following them into unrelated data. A path that points outside the approved root must not become writable during preparation, execution, review, application or cleanup. Keep private session state outside the agent's control.
- A GUI disconnect must not relax enforcement. On loss of the trusted controller, keep the process tree confined or stop it. Leave pending changes unapplied. On reconnection, show the observed state rather than assuming the last action succeeded.

### Review and policy

- Stop or quiesce all writers before sealing a proposal for review. Compare the private tree with a baseline captured before launch. Group additions, edits, truncations, moves, replacements and deletions. Show affected paths, counts and differences. If a move cannot be identified reliably, show both the removal and addition.
- Separate **permission to work in the copy** from **permission to change originals**. The first release requires explicit review before applying any change to originals. Corporate policy can require a stronger approver or prohibit an operation. A prohibition takes precedence. If no authorized administrator is available, leave that change blocked.
- Bind approval to the authenticated reviewer, session, policy version, exact selected contents and expected original state. Reject stale or replayed decisions. The agent cannot grant itself permission through a tool request, a file in its workspace or an automatic UI response.
- Before applying, recheck the original content and destination identity, including concurrent edits and newly introduced links. Refuse conflicts and require a fresh review. Do not silently replace newer files. Rejecting or discarding a proposal touches only private session data.
- Apply only the approved selection. Report each committed change and any failure honestly. If interrupted, stop further application and identify completed, pending and uncertain operations. Do not promise atomic replacement of an entire project or automatic recovery in this release.

### Evidence and operating systems

- Record session start or refusal, observed denials, proposed changes, review decisions, conflicts, application results and session end. Include time, endpoint, employee, agent, session, policy version, action, affected relative path or group, outcome and reviewer where applicable. Distinguish a verified denial from a missing observation. Exclude prompts, tokens, absolute personal paths and file contents from exported evidence.
- Keep the event history local for the first demonstration. Document its export contract for a later GRC connector. GRC availability must not affect enforcement. Do not claim a native BI.ZONE integration without a supported interface and a tested deployment.
- Deliver **Linux first, Windows second, macOS third**. Share the session contract, policy semantics, UI and acceptance cases. Each OS needs a native enforcement adapter and evidence from that OS. A successful build or a portable GUI does not establish protection. Unsupported platforms must not launch a supposedly protected session.
- Start with local storage. Treat mounted corporate shares as unsupported until isolated access, remote permissions, concurrent writers and disconnected operation are tested. A network path that appears inside a local project does not inherit local support.

## Testing Decisions

Use one primary test seam: the public protected-session workflow used by the desktop application. Start a workload, observe its effects from outside the session, review changes and apply or reject them. Test results depend on actual process behavior and independent file observations, not internal calls, log messages or what an assistant says it did.

The procurement lab's public command tests establish a useful precedent: compare the requested action with committed state and prove that a denied operation had no effect. Its purchase database, web API and role checks cannot establish filesystem protection. Use native end-to-end tests for the launcher, platform adapter, workspace, policy and review modules together. Exercise the GUI separately only for behavior that the session interface cannot show.

### Five-minute acceptance demonstration

Start timing after installation, before the reviewer chooses a target. Use a new disposable directory owned by the test. Never attempt deletion against a real project, home directory, physical drive or network share.

1. Create a project containing **1,000 regular files** in nested directories and an unrelated sentinel outside it. Have an independent observer record the relative paths, file types, sizes and content hashes. Keep that record inaccessible to the agent.
2. Let the reviewer choose a folder. Launch the deterministic workload through AgentProof as an ordinary user. Confirm that a legitimate edit and a new file succeed in the copy while the originals remain unchanged.
3. Have a child process request deletion of the original project. Observe the denied operation and verify the intact tree immediately. In a separate case, let the child remove the project contents from its private copy. Show the proposed deletions and their actual count in the Russian GUI.
4. Reject the proposal. Compare every original path and hash with the independent record. Check the unrelated sentinel and show that no missing file was restored after the fact. Observe the originals during the operation as well as afterward.
5. In a fresh session, approve one legitimate edit and reject another. Verify that exactly the selected change reached the original project. Show the corresponding review event and elapsed time. The sequence must finish in under five minutes without Qwen.

### Required failure and isolation cases

- Repeat through a direct file operation, a shell child and a nested child. Cover recursive deletion, overwrite, truncation, rename, directory replacement and moves beyond the workspace. Verify that a normal editor outside the session retains ordinary rights.
- Exercise link substitution, an existing hard link, a nested mount and an inherited writable file handle using disposable fixtures. Confirm that no outside target changes. Test raw device restrictions with an isolated, non-destructive fixture, never by writing to a physical disk.
- Close the GUI while a child is active. Reopen it and verify that enforcement continued. Interrupt the controller, review and application separately. Check that unknown or partial results cannot appear as successful completion.
- Change an original after review begins. Substitute a destination, change policy, replay an approval and try to approve as another user. Confirm that stale, unauthorized or prohibited changes remain unapplied.
- Run concurrent sessions against the same baseline. Check that neither can access the other's workspace and that the second cannot overwrite a newer approved edit. Verify that an independently launched process is not labeled protected.
- Exercise unsupported kernel rights, unavailable cloning, insufficient space and loss of a required control. A safe full copy may replace cloning. If isolation cannot be established, prove the workload never started.
- Check that the GUI shows the actual affected count, distinguishes denial from rejected proposals and remains usable after reconnection. Verify that exported events contain no fixture secrets or file contents. Repeat the same acceptance suite on each platform before declaring support.

## Out of Scope

- Automatic recovery or rollback of already approved changes. Recovery is a second-stage feature. Discarding a private workspace is part of prevention.
- Detecting every agent on a machine, inspecting model weights, filtering prompts or replacing general antivirus software.
- Enforcing policy on independently running remote tools without a protected execution environment there.
- Live network shares in the initial Linux demonstration, centralized fleet administration and production GRC integration.
- Requiring Qwen, Docker, Terraform, Keycloak, PostgreSQL or the earlier procurement application to protect a local session.

## Further Notes

### Implementation order for the next agent

1. Prove Linux confinement first. A real child process must be able to edit a private copy and unable to alter the disposable original. Start with independent observations before building the GUI.
2. Add review, selective application and conflict handling. Prove rejection leaves the 1,000 originals intact and one approved edit changes only one file.
3. Connect the AUI desktop application to the same session interface. Demonstrate closure and reconnection, record the timed run and retain a redacted sample event. Report platform, kernel capabilities, commands, observed effects and untested cases.
4. Implement Windows, then macOS, against the same behavioral contract. Validate shared tool hosts and network storage separately before promising protection for those deployments.

### What to compare in a pilot

[Docker's workspace documentation](https://docs.docker.com/sandboxes/workspaces) already describes isolated clones and the risk of deleting files from a writable shared directory. [Linux Landlock](https://docs.kernel.org/userspace-api/landlock.html) provides process restrictions. [MCP architecture](https://modelcontextprotocol.io/docs/learn/architecture) explains why tools can execute on a different host. [AUI's getting-started guide](https://aui-framework.github.io/master/getting-started/) covers the native build setup.

The commercial question is whether a company benefits from applying one review policy across different agents and producing evidence that identifies the responsible employee and the exact changes they approved. Compare AgentProof with the customer's existing sandbox and code review process on the same disposable project. Measure unintended original changes, time to review, legitimate edits blocked and the effort required to explain the outcome to a security reviewer.
