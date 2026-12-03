# Clovisor beside Agent Substrate's egress gateway

Clovisor as the additional `ext_proc` of Substrate's egress gateway
(milestones 7.4 to 7.6), its relay (8.1 to 8.3, 8.5), and its replicas
(8.4). Substrate verifies each Actor and applies its
`EgressPolicy`. Clovisor then decides each request Substrate allowed
against the Actor's profile, narrates its refusals, and keeps each
Actor's timeline, across restarts of its pod.

- `clovisor.yaml`: namespace, ServiceAccount, Services (and the
  replicas' headless `clovisor-peers`), the relay's NetworkPolicy and
  the pod's egress one, and
  the StatefulSet, two replicas with a state volume each and the relay's
  Envoy beside the node agent (`${CLOVISOR_IMAGE}` is substituted when
  applied). The relay (8.1)
  takes Actors' model calls whole, through Substrate's gateway:
  operator guide §17, The relay.
- `Dockerfile`: built by `make substrate-image`.
- `policy/`: profiles and ceilings for Substrate's egress and sandbox
  demos, for the coding agents as Actors, and for the relay demo (8.2,
  8.5: `relay-demo`, for the `relay-<agent>` ActorTemplates, a ceiling
  each), loaded from the `clovisor-policy` ConfigMap.
- `sandbox-audit.yaml` and `worker/`: the sandbox audit (7.5): a sink on
  every node, and the worker image that gives sandboxes its trace session.
- `agents/`: Actor images with each coding agent (Claude Code, Codex,
  Gemini CLI, OpenCode) at the version `integration/agents` pins, their
  ActorTemplate, and the script that runs one turn (7.6), with the
  model it asks for and its own MCP client's server set per turn (8.5),
  and Claude Code on Bedrock's API (`AGENT_API=bedrock`).
- `ate-setup-hook-attributes.patch`: Substrate's `ate-setup` (at
  7319f1af), patched so the hook also sends the address the Actor
  dialed. Without it, Clovisor refuses every request.

Install and operation are in `docs/operator-guide.md`: §4 for how each
piece works, §17 for running them on Kubernetes. The end-to-end check is
`make substrate-setup` then `make substrate-e2e`, and `make substrate-clean`
and `make substrate-delete` undo them (`integration/substrate/`; operator
guide §16). `.github/workflows/substrate.yml` runs them weekly.
