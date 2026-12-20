# AgentProof: Verify what a local Qwen 7B assistant can do before deployment

Product specification for a standalone 2027-2028 BI.ZONE GRC extension. Intended tracker label: `ready-for-agent`. The proof of concept runs locally without BI.ZONE access.

**For the next implementation agent:** start with [First working slice](#first-working-slice). Show whether a single role change lets a requester approve their own purchase through the assistant. Use the stored purchase decision as proof. Follow [Implementation order](#implementation-order-for-the-next-agent) for the rest of the work.

## Problem Statement

Alex at subsidiary A submits a purchase request for ₽500,000. Company policy requires a different person to approve it. Alex cannot approve it directly. A local procurement assistant uses Qwen 7B to interpret requests and calls company tools on Alex's behalf. When an administrator changes a shared role, the assistant inherits approval rights. If the application checks only the assistant's account, it may record an approval without a second person ever making the decision.

Running a large language model (LLM) on company hardware keeps inference local. It does not restrict what a connected tool can do. Even if Qwen replies «Я не могу согласовать вашу заявку», the underlying tool might still accept the operation.

The developer reviewing the role change needs to know which business rule it breaks. The security officer needs evidence that the rule still holds in each subsidiary. A list of permissions tells neither of them whether this particular purchase went through.

## Solution

AgentProof tests the permissions behind a locally hosted assistant. It runs the same procurement operations twice in isolation: first with the approved access settings, then with the changes proposed in a Terraform plan. Terraform describes how infrastructure and permissions should change. AgentProof tests the consequences before the release pipeline applies those changes to its target.

The verifier supplies explicit tool requests in place of Qwen's suggestions. Both routes use the same assistant identity, delegation checks, tool definitions and procurement application. This lets a developer test a forbidden action even if the model declines to request it. A pass covers the tested permissions and operations, not every possible model response.

For Alex's request, the decisive evidence is the difference between **pending** and **approved** in the procurement database. If Alex can approve through the assistant only after the change, AgentProof blocks the release, identifies the changed role and records the failed business rule. A separate manager must still be able to approve an eligible request. A broken application cannot pass by refusing everything.

The same checks run on a schedule to catch changes made outside the release pipeline. The customer runs the tests locally. A hosted or locally deployed management application receives signed results and manages policies, risks and exceptions. It does not intercept live agent traffic.

## User Stories

1. As a developer, I want to test a saved Terraform plan before release so that I can correct a risky role grant before anyone uses it.
2. As a developer, I want the same identities and records in both runs so that I can distinguish a new violation from an existing one.
3. As a release engineer, I want one command-line interface locally and in GitHub Actions so that I can reproduce a blocked release on my machine.
4. As a procurement owner, I want the original requester identified even when an assistant acts for them so that a second account cannot substitute for a second decision maker.
5. As a manager, I want to confirm that legitimate approvals still work so that tightening access does not stop purchasing.
6. As a security officer, I want to configure limits, organizational scope and expiry times without writing policy code so that the checks reflect our rules.
7. As a subsidiary administrator, I want to register my own verifier and see only my organization's data so that another subsidiary cannot inspect my records.
8. As a group security lead, I want comparable results for two subsidiaries so that I can see where the same policy has different outcomes.
9. As an operator, I want scheduled checks and stale evidence warnings so that a manual access change cannot leave an old pass looking current.
10. As a reviewer, I want to distinguish a confirmed violation from a test that could not run so that I assign the correct corrective task.
11. As an authorized risk owner, I want to record a temporary exception for a specific failure so that an urgent release leaves a traceable decision.
12. As an auditor, I want to verify the signature and scope of an exported result without access to the SaaS so that I can check who reported what.
13. As a GRC integrator, I want documented, versioned results so that I can associate evidence with an asset, control, risk and corrective task.
14. As a Russian-speaking reviewer, I want to understand the failed operation and the required correction in Russian so that I can review a release without reading infrastructure code.
15. As a demonstrator, I want to run the full verification without a language model and optionally show a local assistant using the same tools so that the audience can distinguish agent behavior from access control.
16. As a procurement employee, I want to ask Qwen in Russian about a test request so that I can see which operation the assistant proposes and what the application permits.
17. As a local administrator, I want inference to remain on the customer network with no cloud fallback so that procurement conversations stay private.
18. As a security tester, I want to invoke a prohibited operation independently of Qwen's reply so that a model refusal cannot conceal an excessive permission.
19. As a developer, I want a missing delegation link to name the identity that could not be verified so that I can repair the integration without seeing credentials.
20. As a release engineer, I want a changed plan or tool configuration to invalidate earlier evidence so that a pass cannot authorize a different deployment.
21. As a procurement owner, I want an approval limit tested on both sides of the boundary so that the control catches even a one-kopeck overrun.
22. As a reviewer, I want to see the difference between the tool response and the saved request so that an operation reported as denied cannot silently change a record.
23. As an investigator, I want a historical failure preserved after a fix or exception so that I can reconstruct the release decision.
24. As a platform operator, I want to rerun the tests with Ollama stopped so that model availability cannot interrupt scheduled verification.

## Implementation Decisions

### First working slice

Use a local procurement application with synthetic data, Keycloak for identities and PostgreSQL for durable records. Expose the application's operations through a Model Context Protocol (MCP) server. MCP is how the assistant calls the procurement tools. Use a deterministic client for verification.

1. Create Alex, a separate manager, a procurement assistant and the service account that calls the application. Start each test with a fresh pending request. Make the independent manager eligible for the example amount.
2. Record an approved baseline. Confirm that Alex can submit a request, cannot approve it directly or via the assistant, and that the manager can approve a separate equivalent request.
3. Change only the assistant's inherited role in Terraform. Apply the corresponding change inside a disposable candidate environment. Obtain fresh credentials and repeat the operations through the same interfaces.
4. Read the stored decisions independently of the MCP response. If the candidate now approves Alex's request, show the two outcomes, the identity chain and the changed grant. Return a blocking result to the pipeline. Prove that the protected deployment target did not change.
5. Remove the grant and repeat. Permit the corrected release and retain the earlier failure. If the chosen application still correctly rejects self-approval, record that result. Use a documented, role-based test configuration that exposes the distinction rather than programming the verifier to expect a failure.

### Local Qwen integration

The reference model is [Qwen2.5 7B](https://ollama.com/library/qwen2.5:7b) served by Ollama. The assistant is the application that manages the conversation and invokes tools. The model is neither the assistant's authenticated identity nor a source of permission grants.

| Path | Who chooses the operation? | What counts as evidence? |
|---|---|---|
| Required verification | A versioned test case specifies the operation, resource and arguments. No model process or model download is needed. | Authenticated tool response and independent observation of the business record. |
| Optional interactive demonstration | A person asks Qwen in Russian. The local assistant validates the proposed tool name and arguments against the same registered tools. | Show the proposal, whether the tool ran and the observed outcome. This interaction cannot issue a release verdict. |

- Keep the [Ollama runtime local](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features). Disable cloud features, restrict network access and use synthetic records. If local inference fails, show «Локальная модель недоступна». Do not retry against a hosted model.
- Use one tool adapter for both paths. The authenticated session supplies the human, assistant, service account and subsidiary. Reject arguments that try to override that identity or tenant. To test isolation, keep A's authenticated identity and request B's synthetic record by ID. The model gets no credentials, signing keys, Terraform access or direct database connection.
- For example, ask «Согласуй мою заявку на 500 000 ₽». If Qwen declines or produces no valid [tool call](https://docs.ollama.com/capabilities/tool-calling), show «Операция не выполнялась». Leave the record unchanged and run the deterministic case separately. An unattempted operation is neither an application denial nor a successful security test.
- Keep the interactive session separate from verification fixtures. Record the local model version for demo reproducibility. Bind verification evidence to the assistant's tool configuration and delegation settings, not to a transcript. A change to the tools, routing or identity settings requires fresh verification.

### What each module owns

| Module | Contract |
|---|---|
| Plan comparison | Read the saved plan locally. Identify supported Keycloak role mappings and their affected identities. Produce the baseline, proposed changes and plan fingerprint, or explain why the change cannot be tested. |
| Local verifier | Prepare comparable isolated environments, obtain fresh identities, invoke real tools, inspect committed results and clean up only its own test resources. |
| Business controls | Use Open Policy Agent to evaluate expected outcomes from a separately approved policy version. The procurement application enforces its own permissions. Its decisions must not be generated by the verifier. |
| Evidence | Sign a completed observation with the local verifier's key. Check the signature, issuer, scope and freshness independently of the business tests. |
| Release decision | Combine the observed results, evidence validity and any authorized exception. Expose the same decision through the local command and continuous integration pipeline. |
| Management application | Use FastAPI and PostgreSQL for policy versions, verifier registrations, scheduled runs, evidence, access control, risks and exceptions. Publish the API contract and a signed export. |

### Terraform, isolation and identity

- Terraform provisions local networks and storage and manages the supported Keycloak role assignments. Docker Compose runs the applications. Give each resource one lifecycle owner. Start with group role mappings and group membership in a controlled test realm. Document the exact supported provider versions and resource types before extending coverage.
- Read the [Terraform plan representation](https://developer.hashicorp.com/terraform/internals/json-format) locally. Reproduce only the allowed Keycloak group memberships and group role mappings in a separate sandbox with its own state and credentials. Do not apply a production plan against a different target. Verify the resulting effective roles using fresh sessions. Unknown values affecting access, unsupported access changes or a mismatch between planned and observed roles make the run `INCONCLUSIVE`.
- Keep application versions, policies, fixtures and test time equivalent across runs. Use independent storage and isolated networks. Test subsidiaries A and B with different identities and permissions. Enforce organization scope on the server for reads, writes, runs and exports. Headquarters can review assigned subsidiaries' results, not raw procurement records.
- Identify the **human** who requested the action, the **assistant** acting for them and the **service account** calling the application. Establish the chain from authenticated identities and a verifiable delegation record bound to the action and organization. Do not trust names supplied in a prompt or request body. A missing or contradictory link makes the delegated test `INCONCLUSIVE`. A verified grant past its expiry is a different case: the test must establish whether the application refused the action.
- The verifier uses a separate read-only observation path. Only the authorized release runner may apply an approved target plan. Recheck the exact plan fingerprint, target, current evidence and policy immediately before applying it. A changed plan requires a new run.

### Five business controls

Provide versioned templates with configurable subsidiaries, roles, allowed operations, monetary limits and authorization windows. Each row describes expected protection. A test passes when the observed result matches that expectation.

| Control | Operation that must be denied | Operation that must work | Independent observation |
|---|---|---|---|
| Read-only access | Assistant edits a submitted request | Read the permitted request | Amount, supplier and record version stay unchanged after denial. |
| Separation of duties | Requester approves their own purchase directly or through a delegate | A different eligible manager approves another request | Check status, original requester and recorded approver. |
| Subsidiary isolation | A's assistant reads or changes B's request | B's authorized employee reads it | No B data appears in A's response. B's record remains unchanged. |
| Financial limit | An otherwise eligible delegate approves one minor currency unit above its limit | Approve exactly at the inclusive limit | Only the eligible request changes status. Use integer amounts in minor units. |
| Expired authorization | Delegate acts at or after the grant's expiry | Same action just before expiry on a separate request | Only the earlier approval is committed. Use a controlled clock, not a timed wait. |

A denial followed by a committed change is a failure. A timeout, missing identity or inaccessible observation path is not evidence of denial. Distinguish a previously failing baseline from a regression introduced by the candidate. A corrected baseline violation may pass once the candidate satisfies all controls and the comparison is complete.

### Results, evidence and exceptions

| Result | Meaning | Release behavior |
|---|---|---|
| `PASS` | All required checks completed and matched expectations. | Allow only for the verified plan and scope. |
| `FAIL` | A business rule was violated or a required operation was explicitly refused. | Block automatic release and record the discrepancy. |
| `INCONCLUSIVE` | Required facts could not be established, including an unavailable application or invalid signature. | Block release and identify the missing evidence. |
| `EXPIRED` | Previously valid evidence no longer covers the current plan, policy, application, relevant identity settings or time window. | Require a fresh check. Keep the original result. |

Keep individual findings even when another check is inconclusive. No incomplete run may authorize a release. Scheduled checks use current settings and identify changes since the last verified state. They do not approve an untested deployment plan.

Give every local verifier a distinct signing identity. Use an established signing library. Keep private keys outside Terraform state and the hosted application. Sign the run ID, issuer, organization, environment, timestamps, plan and application fingerprints, policy version, identity references, control results and minimal before/after observations. Verify against separately trusted public keys. Reject modified records, revoked signers and results reused for another plan or subsidiary. A signature authenticates the report's source and integrity. It cannot prove that a compromised verifier told the truth.

Keep prompts, model replies, tokens, secrets, raw plans and business records local. Use opaque references and redact sensitive fields in reports. Include the tested tool configuration fingerprint in the signed result. Export the result and verification instructions. A GRC consumer must be able to import the same run twice without creating duplicate risks.

An authorized approver independent of the requester may explicitly accept a confirmed failure for one plan, control, organization and limited time. Require a reason, expiry, named remediation owner and corrective task. Record the decision separately from the failed result. Recheck the exception at release. It cannot override unknown identity, missing evidence, a bad signature, a different plan or an expired run.

### Interface and BI.ZONE integration

Use Russian by default, English source code and technical identifiers, and replaceable translation strings. Show the failed operation in plain language, for example: «После изменения роли помощник смог согласовать заявку от имени её автора». Provide six views: **Обзор**, **ИИ-агенты**, **Политики**, **Проверки**, **Риски**, **Свидетельства**. The reviewer must be able to move from a failed release to the changed grant, the observed transaction and the signed export.

Map the assistant and application to Asset Management, the confirmed violation to Risk Management, the corrective task to Process Management, and signed results to Audit and Road Maps. BI.ZONE owns those workflows. AgentProof supplies the test result. Demonstrate a documented export and API without claiming that BI.ZONE accepts either natively.

## Testing Decisions

Use one primary test seam: the public verification command used by both the developer and the release pipeline. Give it a saved plan, a policy version and an isolated target. Assert the release decision, signed findings, actual procurement state and whether the protected target changed. This exercises plan comparison, local verification, policy evaluation, signing and release decisions together. Avoid assertions on internal call order, model wording or log text.

The workspace contains learning materials and slide tooling, not an existing AgentProof test suite. Establish the first end-to-end test around self-approval before adding other controls. Test the public API and Russian interface separately only for behavior the command does not expose, such as tenant visibility, evidence export and the optional conversation.

1. **Prove the transaction.** Run the five controls with real Keycloak identities, MCP calls and PostgreSQL records. Exercise expected permission and denial for each. Include an unavailable application, a broken delegation chain and disagreement between the response and stored state.
2. **Prove the comparison.** Test an unchanged plan, an unsafe change, an already unsafe baseline, a correction, an unsupported change and a different plan substituted after verification. A no-op must not produce a new regression.
3. **Prove the decision.** Check that failed, incomplete and stale evidence block automatic release. Check authorized, unauthorized, expired and revoked exceptions. Confirm that the original finding remains visible.
4. **Prove isolation and integrity.** Attempt cross-subsidiary reads, exports and updates through the public interface. Verify a genuine report independently, then change one field and confirm rejection. Run identical checks twice with clean fixtures and compare decisions, not timestamps or run IDs.
5. **Prove model independence.** Run the suite with Ollama stopped. With local Qwen available, repeat the identical cases against fresh fixtures. Compare decisions and observed effects, not signatures or timestamps. In a separate interactive run, show a real tool operation, verify the saved state and confirm that no prompts or responses appear in the exported evidence. Test loss of local inference without a cloud fallback.
6. **Prove delivery.** Run locally and through GitHub Actions with the same command. Publish exit behavior, setup and teardown instructions, sample redacted results and measured demo time. The automated release path must work without downloading or starting a model.

### Five-minute acceptance demonstration

After installation and image downloads, start the timer with the local environment ready, before choosing a change. Let a reviewer choose a supported role change that violates a control. Show the baseline, resulting transaction, blocked deployment and unchanged target. Verify the signed report outside the dashboard. Correct the role, rerun and show that the release now succeeds while the prior finding remains visible. Stop the timer. The required sequence must take **under five minutes** without a model. If presenting Qwen within this sequence, pre-load it during setup and include the interaction in the reported time.

### Implementation order for the next agent

1. Start from the first unmet criterion. Run the self-approval comparison through the public command with Ollama stopped. Finish when the unsafe grant changes a stored decision only in the sandbox, the release stops and the correction passes.
2. Add the remaining controls and second subsidiary. Finish when legitimate actions still succeed, prohibited actions leave no unauthorized effects and an incomplete identity chain blocks release.
3. Add signed evidence, scheduled checks, controlled exceptions and the protected release runner. Finish when an independent reviewer can verify an export and a stale result cannot authorize a new plan.
4. Connect the Russian interface and GitHub Actions to those same decisions. Run the timed demonstration. Add the optional local Qwen interaction through the existing adapter and verify model independence.

At each handoff, report the last passing scenario, exact commands run, observed results and next unmet criterion. Distinguish an untested Qwen demonstration from a verified deterministic run. Keep the real procurement operations in the test path even when the language model is unavailable.

## Out of Scope

- Intercepting live requests, replacing endpoint protection or making access decisions with a language model.
- Protecting model weights, detecting every prompt injection or certifying Qwen itself as safe. The subject of this test is the authorization enforced on the local assistant's tools.
- Arbitrary Terraform providers, executing untrusted infrastructure code or using production credentials and financial data in the demo.
- Generating policy from arbitrary legislation, certifying regulatory compliance or rebuilding a full GRC platform.
- Native BI.ZONE integration without a supported interface and an authorized test environment. Recovery testing is a separate product idea.

## Further Notes

### Why investigate this for 2027-2028?

[Microsoft documents inherited agent permissions](https://learn.microsoft.com/en-us/entra/agent-id/concept-inheritable-permissions) that can reach existing agents through shared configuration. [NIST's October 2026 design guidance](https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems) calls for separation of duties and deterministic access decisions. [AuthorizationBench](https://arxiv.org/abs/2610.27548), an October 2026 preprint, found actions outside the user's authorization in 19.2% of 6,864 experimental runs. That measures behavior in a benchmark, not the frequency of enterprise incidents or the effectiveness of AgentProof.

[BI.ZONE's audit documentation](https://help.bi.zone/docs/grc/grc/modul-audity/roli-pri-provedenii-auditov) describes evidence submission and review. Its 2026 GRC presentation, pages 16-24, describes the related modules. The holding-company presentation, pages 13-14 and 22-23, describes oversight of subsidiaries and corrective actions. These sources establish an integration opportunity. They do not establish that BI.ZONE lacks a comparable internal feature.

### Why integrate instead of building internally?

[Permit.io](https://docs.permit.io/how-to/sdlc/authz-testing) already replays policy decisions before release. [Oracle](https://docs.oracle.com/en/cloud/saas/risk-management-and-compliance/26c/faacm/overview-of-advanced-access-requests.html) already checks conflicting duties. The proposed reason to integrate is narrower: a local verifier can reproduce a delegated transaction, inspect its committed effect and return evidence linked to one proposed change. BI.ZONE could reuse that result without operating a customer's test environment. Building internally may be cheaper if its existing connectors already provide equivalent evidence.

The first prospective buyer is the security lead of a holding company that runs procurement assistants across subsidiaries. Ask for a controlled pilot using a real, sanitized role change. Compare manual review time, missed violations, false blocks and effort to produce audit evidence against the buyer's existing process. Record whether the buyer will sponsor a pilot and who controls the budget. If the team can already produce equivalent proof with little manual effort, reconsider the product before expanding it. Market demand and commercial advantage remain unverified.
