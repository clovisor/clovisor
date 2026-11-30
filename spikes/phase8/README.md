# Phase 8.0 spikes

Not production code. The results are in the design doc's
[8.0 spike results](../../docs/agent-egress-design.md#80-spike-results-2026-11-30).

The question: can an Actor's model and MCP traffic reach Clovisor whole,
through Agent Substrate's egress gateway, by naming a relay in the
cluster as the agent's base URL, with Clovisor's hook telling the relay
which run each request is?

| Path | What |
|---|---|
| `relay/` | A stand-in for the relay: it logs what reaches it (the `x-clovisor-*` headers, the body's length and hash, the caller), forwards `/<host>/<path>` to `http://<host>/<path>` for the hosts it is given, streaming, and answers `/_relay/echo`, `/_relay/hold?s=N` and `/_relay/sse?n=N&gap=MS` itself. `-tls` also serves HTTPS with a self-signed certificate. |
| `relay.yaml` | Its Deployment, Service (80, and 443 for the TLS check) and a NetworkPolicy admitting only Substrate's egress gateway pods, in `clovisor-system`. |
| `hook-header.patch` | A throwaway change to Clovisor's hook: with `CLOVISOR_SPIKE_HEADER` set, each request it allows beside the gateway gets `x-clovisor-run: <run>`, replacing one the Actor sent. Unsigned. |
| `run.sh` | The spike, on the cluster `make substrate-e2e` leaves: the relay deployed, Clovisor on the patched image with a rule for the relay in the demo profiles, then the checks below. Puts Clovisor's image and policy back, and removes the relay, at the end. |

```sh
git apply spikes/phase8/hook-header.patch
make substrate-image CLOVISOR_IMAGE=localhost:5001/clovisor:spike-header
git checkout libclovisor/extproc.go
SPIKE_IMAGE=localhost:5001/clovisor:spike-header spikes/phase8/run.sh
# PROBE=0 skips the probe Actor's checks; AGENTS="codex ..." picks agents;
# HOLDS="10 70" picks the hold times.
```

## Results (2026-11-30, kind on arm64, Substrate at 7319f1af)

From an Actor of the `claude-code` template (bash and curl), through the
gateway's cleartext chain to `relay.clovisor-system.svc.cluster.local:80`:

| Check | Result |
|---|---|
| The run header | Present on every request, the Actor's run (`agentctl events`). An `x-clovisor-run: forged` the Actor sent was replaced. **An `x-clovisor-other: kept` it sent passed through**: the hook replaces what it sets, nothing else. |
| Caller | Always the gateway pod's address (10.244.0.24). |
| A 100 kB body | Intact: the SHA-256 the Actor computed is the relay's. |
| An 8 MB body | 200, in 25 ms. |
| An event stream, 5 events 1 s apart | Each arrived 1–2 ms after the relay sent it: not buffered by the gateway or the hook. |
| A request held 10 s, 70 s, 130 s | 200 after 10.01 s, 70.02 s, 130.01 s. The hook's 2 s timeout bounds its own answer only. |
| Forwarded to the scripted model, `stream: true` | The model's SSE came back through the relay. |
| HTTPS to the relay, self-signed | 503 from the gateway: `CERTIFICATE_VERIFY_FAILED … unable to get local issuer certificate`, on its terminated (`mitm`) leg. |

From a pod in `default`, not the gateway: the relay did not answer (timed
out, the NetworkPolicy, enforced by kindnet). The scripted model, with no
policy, answered it.

The agents, each in an Actor of its 7.6 template, one turn with
`MODEL_URL=http://relay.clovisor-system.svc.cluster.local/mockmodel.egress-target.svc.cluster.local`:

| Agent | Turn | Model calls at the relay, each with the run header |
|---|---|---|
| Claude Code 2.1.332 | finished | 3: `HEAD /api/hello`, then 2 × `POST /v1/messages?beta=true` (47 and 48 kB) |
| Codex 0.172.0 | finished | 2 × `POST /v1/responses` (40 and 41 kB) |
| Gemini CLI 0.71.1 | finished | 2 × `POST /v1beta/models/mock:streamGenerateContent?alt=sse` (49 and 50 kB) |
| OpenCode 1.19.6 | finished | 3 × `POST /v1/chat/completions` (3, 31 and 31 kB) |

Each kept the base URL's path prefix. In the first run, the other three
Actors did not answer: the script left each Actor running. With each
deleted before the next, all three ran.

Not covered: Clovisor's `ext_proc` behind an Envoy at the relay (as
explicit mode on a node, 8.1), a signature on the header, an MCP server
(the event stream stands in for its responses), and more than one
replica.
