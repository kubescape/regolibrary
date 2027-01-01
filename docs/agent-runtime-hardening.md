# Agent Runtime Hardening

The framework scans Kubernetes resources that Kubescape can discover: Agent
Sandbox `Sandbox` and `SandboxTemplate`, Agent Substrate `WorkerPool`, and
Kagent `Harness`, `SandboxTemplate`, `RemoteMCPServer`, `ModelProviderConfig`,
`ModelConfig`, and `EgressPolicy`.

| Control | Evidence |
| --- | --- |
| C-0297 | Sandbox/Template `spec.podTemplate.spec.runtimeClassName` |
| C-0309 | Sandbox/Template service account token automounting |
| C-0311 | Sandbox/Template CPU and memory limits, including init containers |
| C-0312 | Sandbox/Template container images and WorkerPool `spec.workerImage`, pinned to lowercase SHA-256 digests |
| C-0313 | Registries of the C-0312 image fields and of `spec.workload.image` on Kagent Harness and SandboxTemplate resources |
| C-0314 | SandboxTemplate managed networking |
| C-0315 | Opt-in, explicit empty SandboxTemplate egress list |
| C-0316 | SandboxTemplate claim override policies |
| C-0317 | WorkerPool `spec.template.resources.limits` ceilings |
| C-0323 | Kagent model credentials: no `tokenPassthrough` on `ModelConfig` or `ModelProviderConfig`, and `spec.apiKeySecret`, `spec.actorJwt` or `spec.tokenExchange` on a `ModelConfig` for an API-key provider |
| C-0324 | Kagent TLS verification: `spec.tls.disableVerify` must not be `true` on `ModelConfig` or `RemoteMCPServer` |
| C-0326 | Kagent plaintext HTTP upstream URLs across `RemoteMCPServer`, `ModelProviderConfig`, `ModelConfig` (excluding `foundry.endpointFrom`), and `EgressPolicy` origins |
| C-0327 | Kagent RemoteMCPServer authentication: a credential header in `spec.headersFrom`, `spec.tokenPassthrough: true`, `spec.actorJwt`, or `spec.tokenExchange` |

Runtime isolation reuses C-0297 and its `hardenedSandboxRuntimeClasses` input
(default: `gvisor`); there is no second runtime-class control or allowlist.
An absent or empty list disables the rule. Add `kata` to this shared list if
that RuntimeClass is approved in your cluster.

`imageRepositoryAllowList` is also disabled when absent or empty. When it
contains `docker.io`, unqualified images such as `nginx`, `nginx:1.27`,
`nginx@sha256:...`, and `library/nginx` are treated as Docker Hub references.
Explicit registry hosts and ports are not treated as Docker Hub.

For `api.kagent.dev/v1alpha3`, file and cluster scans check a
`SandboxTemplate` image or an explicit `Harness` image override at
`spec.workload.image`. A built-in Harness can omit the image. Its runtime
image then comes from the installed Kagent release, outside the scanned
resource. An omitted override produces no finding from either image check.
A BYO Harness and every SandboxTemplate must specify an image.
Kagent admission requires digest-pinned references for these fields.

C-0313 checks the registry against the configured list. To check for a
Cosign signature on the declared image, run C-0237 separately with registry
access. Its signature lookup also runs when the registry allowlist is empty.
C-0237 checks signature presence. Trusted-signer verification (C-0236) targets
standard Kubernetes workloads.

C-0314 checks only controller management. It intentionally permits the managed
default, which allows public internet. The existing C-0301 egress control is
stronger: it requires an explicitly scoped policy. C-0315 is stricter still
when `agentSandboxEgressMode: ["strict"]` is enabled: it requires an explicit
`networkPolicy.egress: []` and permits no destinations. These are separate
posture requirements; managed networking alone does not establish strict egress.

Worker Pod ceilings use all configured `cpu_limit_max` and `memory_limit_max`
values, so limits must satisfy every configured maximum. They describe Worker
Pod resources, not per-actor limits.

## OWASP LLM and MITRE ATLAS mapping

This table relates each control to the
[OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
and to [MITRE ATLAS](https://atlas.mitre.org/) (atlas-data release 2026.10,
data format 6.1.0). It is guidance for reading findings, not a compliance claim, and it
is not encoded in the control JSON. A control appears only where it limits the
listed risk directly. These are posture checks: they reduce the impact of an
attack on the agent's runtime configuration, but they do not detect the attack
or prevent the prompt-level cause (for example LLM01 prompt injection).

| Control | OWASP LLM 2025 | ATLAS technique it constrains | ATLAS mitigation it implements |
| --- | --- | --- | --- |
| C-0297 hardened runtime class | LLM05 Improper Output Handling | AML.T0105 Escape to Host | AML.M0032 Segmentation of AI Agent Components |
| C-0309 service account token automounting | LLM06 Excessive Agency | AML.T0055 Unsecured Credentials (automounted token only) | AML.M0026 Manage AI Agent Service Access |
| C-0311 container resource limits | LLM10 Unbounded Consumption (partial: a CPU and memory limit must be declared; its value is not checked) | — | — |
| C-0312 image digest pinning | LLM03 Supply Chain | AML.T0010.004 Container Registry (pinned references do not follow a changed tag) | — |
| C-0313 image registries | LLM03 Supply Chain | AML.T0010.004 Container Registry | — |
| C-0314 managed network policy | — | — | — |
| C-0315 strict egress policy | LLM02 Sensitive Information Disclosure; LLM06 Excessive Agency (template policy only) | AML.T0025 Exfiltration via Cyber Means; AML.T0086 Exfiltration via AI Agent Tool Invocation (template policy only) | AML.M0032 Segmentation of AI Agent Components (template policy only) |
| C-0316 claim override restrictions | — | — | — |
| C-0317 Worker Pod resource ceilings | LLM10 Unbounded Consumption (only for a resource whose maximum is configured) | AML.T0029 Denial of AI Service; AML.T0034.002 Agentic Resource Consumption (local compute only; only for a resource whose maximum is configured) | AML.M0032 Segmentation of AI Agent Components (only for a resource whose maximum is configured) |
| C-0323 model credential source | LLM02 Sensitive Information Disclosure (`tokenPassthrough` only) | — | — |
| C-0324 TLS verification disabled | LLM02 Sensitive Information Disclosure | — | — |
| C-0326 plaintext upstream endpoint | LLM02 Sensitive Information Disclosure | — | — |
| C-0327 MCP server authentication | LLM06 Excessive Agency (partial: a credential must be declared; whether the server enforces it is not checked) | — | AML.M0028 Enforce Access Controls for AI Agent Tools (caller authentication only, as declared) |

Notes on the choices:

- **C-0297** maps to LLM05 because Agent Sandbox runs model-generated code,
  which is LLM output executed without review; gVisor or Kata limits what that
  code can reach. AML.M0032 names container isolation and code execution
  sandboxing directly.
- **C-0309** checks only `automountServiceAccountToken` on Sandbox and
  SandboxTemplate resources. It stops the automatically mounted token, but not
  a token the Pod mounts explicitly, for example through a projected volume.
- **C-0311** checks only that every container and init container in a Sandbox
  or SandboxTemplate declares a CPU and a memory limit. It does not compare the
  values with any ceiling, so a manifest with an arbitrarily high limit passes.
  That is evidence that a limit exists, not that consumption is bounded to a
  safe level, so the control maps to LLM10 only as a partial measure and has no
  ATLAS technique or mitigation entry.
- **C-0317** compares the WorkerPool's `spec.template.resources.limits` with
  the `cpu_limit_max` and `memory_limit_max` inputs. It checks CPU only when
  `cpu_limit_max` is non-empty and memory only when `memory_limit_max` is
  non-empty; then a missing limit also fails. If a maximum list is empty, the
  rule checks nothing for that resource, including a missing limit. The
  mapping holds only for resources whose maximum is configured.
- Neither control limits external API calls, token budgets or other spend
  outside the Pod, which is part of what AML.T0034.002 covers, and neither caps
  per-actor use inside a shared Worker Pod (see above). At best they limit, not
  prevent, one actor starving others.
- **C-0312** checks only that each image reference has the form
  `@sha256:` followed by 64 lowercase hex characters. A pinned reference keeps
  pointing at the same image if a registry tag is later overwritten, which
  limits the effect of AML.T0010.004 on that workload. It does not stop the tag
  from being overwritten, and it does not check that the digest belongs to a
  trusted image: a malicious image also has a valid digest. It is therefore not
  mapped to AML.M0014 Verify AI Artifacts. Trusted-digest or signature
  verification is a separate control that this framework does not provide.
  **C-0313** only restricts which registries are trusted, so it has no
  mitigation entry either; it is not image signing (AML.M0013).
- **C-0314** checks only that SandboxTemplate networking is controller-managed.
  The managed default still allows public internet, so a passing result does
  not show segmentation or constrained egress, and the control is left
  unmapped.
- **C-0315** checks the SandboxTemplate's own policy: managed networking with
  an explicit empty `networkPolicy.egress` list. Kubernetes NetworkPolicies are
  additive, so another policy that selects the same Pod can still allow egress,
  and enforcement depends on the cluster's network plugin. A passing result
  constrains exfiltration only if no other policy opens egress for that Pod and
  the plugin enforces NetworkPolicy; check the effective policy in the cluster.
  The existing C-0301, outside this framework, requires an explicitly scoped
  policy as well.
- **C-0316** stops claims from replacing template environment variables or
  volume claim templates. No OWASP entry or ATLAS technique describes this
  Kubernetes-level override cleanly, so it is left unmapped.
- **C-0323** checks where a Kagent model credential comes from, not the
  credential itself: it does not confirm that the Secret exists or what the key
  can do. A `ModelConfig` without `spec.provider` is checked as `OpenAI`, the
  CRD default. A missing `spec.apiKeySecret` passes for `Bedrock`, `Foundry`,
  `GeminiVertexAI` and `AnthropicVertexAI`, which use an ambient identity, and
  for `Ollama`, which usually needs no credential. `spec.tokenExchange` (Kagent
  v1.1.1 and later) counts when it has a `tokenUrl` and at least one
  `subjectActorJwt` audience; the token endpoint itself is not checked. Neither
  it nor `spec.actorJwt` counts for `SAPAICore`, where Kagent rejects both. A
  self-hosted
  OpenAI-compatible endpoint without a key is reported, because the resource
  does not show whether the endpoint is meant to be open. A
  `ModelProviderConfig` is reported only for `tokenPassthrough`. The OWASP
  mapping covers that case alone: the caller's token is disclosed to the model
  provider.
- **C-0327** checks only what a Kagent `RemoteMCPServer` declares:
  `spec.tokenPassthrough: true`, `spec.actorJwt`, `spec.tokenExchange`, or a
  credential header in `spec.headersFrom`. `spec.tokenExchange` (Kagent v1.1.1
  and later) counts when it has a `tokenUrl` and at least one `subjectActorJwt`
  audience; the token endpoint itself is not checked. A header counts when its name, ignoring case, is
  `Authorization`, contains `api-key` or `apikey`, or ends in `token`, and it
  has a non-empty literal `value` or any `valueFrom` reference. The match is on
  the name only, so a header such as `X-Apikey-Debug` also counts, and a
  `valueFrom` reference is not resolved, so a missing or empty Secret or
  ConfigMap key still passes. It does not check that the MCP server rejects
  calls without that credential, what the credential is allowed to do, or
  where the header value comes from. AML.M0028 asks the MCP
  server to authenticate callers and to authorize each request; a declared
  credential is evidence for caller authentication only. LLM06's complete
  mediation likewise wants the downstream system to authorize requests, so the
  OWASP mapping is partial. The technique column is empty: the risk is a
  direct call to the MCP server that skips the agent, which no ATLAS technique
  describes, and AML.T0053 covers tools invoked through the agent, which this
  check does not limit on its own.

## API scope

The WorkerPool field and resource ceilings were checked against
[WorkerPoolSpec at v1.0.1](https://github.com/agent-substrate/substrate/blob/20778a6dbb01f13024642851bb592bf67c9fec05/api/infra/k8s/ate/v1/workerpool_types.go)
(`ate.dev/v1`). The rules match WorkerPool at both `ate.dev/v1alpha1` and
`ate.dev/v1`: Substrate served it only at `v1alpha1` up to v0.6.0 and only at
`v1` from v1.0.0. `spec.workerImage` and `spec.template.resources` are the same
in `v1` and in `v1alpha1` from v0.1.0 to v0.6.0 (v0.0.0 used `spec.ateomImage`
and had no `spec.template.resources`).
The `RemoteMCPServer` fields were checked against the
[`api.kagent.dev/v1alpha3` CRD at kagent v1.0.1](https://github.com/kagent-dev/kagent/blob/558e3d761d8ed2b0d23bfef1867a9d1915210121/helm/kagent-crds/templates/api.kagent.dev_remotemcpservers.yaml).
ActorTemplate is an [ATE protobuf resource](https://github.com/agent-substrate/substrate/blob/a9c1bd389403af59520e419d3884d447cf40edd2/pkg/proto/ateapipb/ateapi.proto),
not a Kubernetes CRD. Its environment variables carry literal name/value pairs,
not Kubernetes `secretKeyRef` fields. ActorTemplate image, secret-reference,
and snapshot-location checks are excluded until the scanner has a supported
source of that evidence. This framework makes no claims about actor snapshot
security or encryption.

The CEL companion policies use the same six self-contained controls: C-0297,
C-0309, and C-0311 through C-0314. Their missing/empty allowlist behavior and
Docker Hub resolution match the corresponding Rego rules.

## Validation

The focused framework contract check verifies that the published framework
contains the intended controls, that each control targets file and cluster
scans, and that its rule matches only the supported Agent Sandbox, Agent
Substrate and Kagent resources:

```shell
go test ./gitregostore -run TestAgentRuntimeFrameworkContract -count=1
```

The individual rule fixture suite remains the source of truth for policy
behavior:

```shell
cd testrunner
go test -tags=static rego_test.go -run TestAllRules
```
