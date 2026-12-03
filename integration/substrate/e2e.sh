#!/usr/bin/env bash
# Copyright (c) Authors of Clovisor
#
# All rights reserved. This program and the accompanying materials
# are made available under the terms of the Apache License, Version 2.0
# which accompanies this distribution, and is available at
# http://www.apache.org/licenses/LICENSE-2.0
#
# Clovisor beside Agent Substrate's egress gateway, end to end (milestones
# 7.4 to 7.6), on a kind cluster with Substrate installed with
#   --experimental-additional-egress-extproc-service=clovisor-system/clovisor:9443
# and its egress and sandbox demos. The demos' Actors fetch, or run, what
# they are told to; Substrate's EgressPolicy for them allows everything,
# and Clovisor's profile allows less. Then each coding agent integration/agents
# pins (AGENTS, default all four) runs a turn as an Actor against the
# scripted model in the cluster; then again (RELAY_AGENTS, default AGENTS)
# with Clovisor's relay as its base URL (milestones 8.1 to 8.5).
#
#   CLOVISOR_IMAGE=localhost:5001/clovisor:<tag> integration/substrate/e2e.sh
#   integration/substrate/e2e.sh --cleanup
#
# integration/substrate/setup.sh makes such a cluster. A run leaves Clovisor
# deployed, granted, and the target running; --cleanup removes them all:
# the clovisor-system and egress-target namespaces, the Actors, the
# agents' ActorTemplates, and Clovisor's grant in Substrate's global
# access policy. KUBECTL_CONTEXT picks the cluster (kind-kind). Needs
# kubectl, kubectl-ate, curl, docker, go, openssl, and python3 with PyYAML.
set -o errexit -o nounset -o pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CTX=${KUBECTL_CONTEXT:-kind-kind}
K="kubectl --context ${CTX}"
KATE="kubectl-ate --context ${CTX}"
NS=clovisor-system
ATESPACE=ate-demo-egress
ACTOR=${ACTOR:-clovisor-e2e}
TEMPLATE=egress
TARGET_NS=egress-target
TARGET=whoami.${TARGET_NS}.svc.cluster.local
PEER=spiffe://cluster.local/ns/${NS}/sa/clovisor
WORK=$(mktemp -d "${TMPDIR:-/tmp}/clovisor-e2e.XXXXXX")
PORT=18199
# The sandbox audit (milestone 7.5), on Substrate's sandbox demo.
SBX_NS=ate-demo-sandbox
SBX_POOL=sandbox-workerpool
SBX_TEMPLATE=sandbox-template
SBX_ACTOR=${SBX_ACTOR:-clovisor-sbx}
SBX_PORT=18299
ORIG_ANN=clovisor.dev/original-worker-image
# Coding agents as Actors (milestone 7.6), in the sandbox demo's pool,
# each its own ActorTemplate (deploy/substrate/agents). AGENTS picks them.
AGENTS=${AGENTS:-claude-code codex gemini-cli opencode}
ALL_AGENTS="claude-code codex gemini-cli opencode"
AGENT_PORT=18399
MODEL_URL=http://mockmodel.${TARGET_NS}.svc.cluster.local
# The relay (milestone 8.1), and what it serves the scripted model as.
RELAY=http://clovisor.${NS}.svc.cluster.local
RELAY_MODEL=${RELAY}/mockmodel.${TARGET_NS}.svc.cluster.local
# The scripted model is also a remote MCP server (8.3), under its own name.
MCP_URL=http://mcp.${TARGET_NS}.svc.cluster.local
RELAY_MCP=${RELAY}/mcp.${TARGET_NS}.svc.cluster.local/mcp
# The agents through the relay (8.5): each its own ActorTemplate,
# relay-AGENT, and Actor, clovisor-relay-AGENT.
RELAY_AGENTS=${RELAY_AGENTS-${AGENTS}}
# Clovisor's replicas (8.4).
REPLICAS=${CLOVISOR_REPLICAS:-2}

for t in kubectl kubectl-ate curl python3 docker go openssl; do
  command -v "$t" >/dev/null || { echo "e2e: needs $t" >&2; exit 1; }
done
python3 -c 'import yaml' 2>/dev/null || { echo "e2e: needs PyYAML (python3 -m pip install pyyaml, or apt install python3-yaml)" >&2; exit 1; }

log()  { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
info() { printf '   %s\n' "$*"; }
pass() { printf '\033[1;32mPASS\033[0m %s\n' "$*"; PASSED=$((PASSED+1)); }
fail() { printf '\033[1;31mFAIL\033[0m %s\n' "$*"; FAILED=$((FAILED+1)); }
PASSED=0 FAILED=0
PF=

stop_proxy() {
  if [[ -n "${PF}" ]]; then kill "${PF}" >/dev/null 2>&1 || true; wait "${PF}" 2>/dev/null || true; fi
  PF=
}
cleanup() {
  stop_proxy
  ${K} -n "${NS}" delete pod clovisor-probe --ignore-not-found --wait=false >/dev/null 2>&1 || true
  ${KATE} delete actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  ${KATE} delete actor "${SBX_ACTOR}" -a "${SBX_NS}" >/dev/null 2>&1 || true
  for a in ${ALL_AGENTS}; do
    ${KATE} delete actor "clovisor-${a}" -a "${SBX_NS}" >/dev/null 2>&1 || true
    ${KATE} delete actor "clovisor-relay-${a}" -a "${SBX_NS}" >/dev/null 2>&1 || true
  done
  ${K} -n default delete pod clovisor-outsider --ignore-not-found --wait=false >/dev/null 2>&1 || true
  rm -rf "${WORK}"
}
trap cleanup EXIT

# restore_pool puts the sandbox pool back on Substrate's own worker image.
# It must precede removing the sink: a sandbox of Clovisor's image does not
# start without it.
restore_pool() {
  local orig
  orig=$(${K} -n "${SBX_NS}" get workerpool "${SBX_POOL}" -o jsonpath="{.metadata.annotations.${ORIG_ANN//./\\.}}" 2>/dev/null || true)
  [[ -n "${orig}" ]] || return 0
  ${K} -n "${SBX_NS}" patch workerpool "${SBX_POOL}" --type=json -p \
    "[{\"op\":\"replace\",\"path\":\"/spec/workerImage\",\"value\":\"${orig}\"},{\"op\":\"remove\",\"path\":\"/metadata/annotations/${ORIG_ANN/\//~1}\"}]" >/dev/null
  ${K} -n "${SBX_NS}" rollout status "deployment/${SBX_POOL}" --timeout=300s >/dev/null
  info "the ${SBX_NS}/${SBX_POOL} WorkerPool is back on ${orig}"
}

# grant add|remove: Clovisor as a viewer in Substrate's global access
# policy. The global policy cannot be deleted, only updated.
grant() {
  ${KATE} get access-policy --global -o yaml >"${WORK}/global.yaml" 2>/dev/null || true
  if ! grep -q "^metadata:" "${WORK}/global.yaml"; then
    [[ "$1" == remove ]] && return 0
    printf 'metadata:\n  name: default\nbindings:\n- role: viewer\n  members:\n  - user:%s\n' "${PEER}" >"${WORK}/global-new.yaml"
    ${KATE} create access-policy --global -f "${WORK}/global-new.yaml" >/dev/null
    return
  fi
  python3 - "$1" "${WORK}/global.yaml" "user:${PEER}" >"${WORK}/global-new.yaml" <<'PY'
import sys, yaml
op, path, member = sys.argv[1:4]
doc = yaml.safe_load(open(path)) or {}
bindings = doc.get("bindings") or []
if op == "add":
    for b in bindings:
        if b.get("role") == "viewer":
            b.setdefault("members", [])
            if member not in b["members"]:
                b["members"].append(member)
            break
    else:
        bindings.append({"role": "viewer", "members": [member]})
else:
    for b in bindings:
        b["members"] = [m for m in b.get("members") or [] if m != member]
    bindings = [b for b in bindings if b["members"]]
doc["bindings"] = bindings
yaml.safe_dump(doc, sys.stdout)
PY
  if [[ "$1" == add ]] && grep -q "${PEER}" "${WORK}/global.yaml"; then return; fi
  if [[ "$1" == remove ]] && ! grep -q "${PEER}" "${WORK}/global.yaml"; then return; fi
  ${KATE} update access-policy --global -f "${WORK}/global-new.yaml" >/dev/null
}

if [[ "${1:-}" == "--cleanup" ]]; then
  log "remove Clovisor, its grant, the Actors and the target"
  ${KATE} delete actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  ${KATE} delete actor "${SBX_ACTOR}" -a "${SBX_NS}" >/dev/null 2>&1 || true
  for a in ${ALL_AGENTS}; do
    ${KATE} delete actor "clovisor-${a}" -a "${SBX_NS}" >/dev/null 2>&1 || true
    ${KATE} delete actor-template "${a}" -a "${SBX_NS}" >/dev/null 2>&1 || true
    ${KATE} delete actor "clovisor-relay-${a}" -a "${SBX_NS}" >/dev/null 2>&1 || true
    ${KATE} delete actor-template "relay-${a}" -a "${SBX_NS}" >/dev/null 2>&1 || true
  done
  # The relay's one template before 8.5.
  ${KATE} delete actor-template relay -a "${SBX_NS}" >/dev/null 2>&1 || true
  restore_pool
  grant remove
  ${KATE} get access-policy --global -o yaml 2>/dev/null | grep -q "${PEER}" && { echo "e2e: ${PEER} is still in the global access policy" >&2; exit 1; }
  ${K} delete namespace "${NS}" "${TARGET_NS}" --ignore-not-found --wait=true --timeout=180s >/dev/null
  info "removed: namespaces ${NS} and ${TARGET_NS}, the Actors, the agents' templates, ${PEER}'s grant"
  exit 0
fi
[[ $# -eq 0 ]] || { echo "usage: $0 [--cleanup]" >&2; exit 2; }
: "${CLOVISOR_IMAGE:?set CLOVISOR_IMAGE (make substrate-e2e does)}"

# Clovisor's replicas (8.4): pod names, sorted.
cpods() { ${K} -n "${NS}" get pod -l app=clovisor -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | sort; }
# agentctl in a Clovisor pod: the first, or POD= the one named.
agentctl() { ${K} -n "${NS}" exec "pod/${POD_AT:-$(cpods | head -1)}" -c clovisor -- agentctl "$@"; }
# agentctl in each replica, the outputs one after another.
agentctl_all() { local p; for p in $(cpods); do POD_AT=${p} agentctl "$@"; done; }
# Every replica's log.
clogs() { local p; for p in $(cpods); do ${K} -n "${NS}" logs "pod/${p}" -c clovisor 2>/dev/null; done; }

# replicas_ready: each replica lists all REPLICAS, then a listing interval
# more, so none decides alone an Actor another owns.
replicas_ready() {
  local p n seen
  for _ in $(seq 1 30); do
    seen=0
    for p in $(cpods); do
      n=$(POD_AT=${p} agentctl status 2>/dev/null | sed -n 's/^Replica  *\S*, of \(.*\);.*/\1/p' | tr ',' '\n' | grep -c .)
      [[ "${n}" == "${REPLICAS}" ]] && seen=$((seen+1))
    done
    [[ "${seen}" == "${REPLICAS}" ]] && break
    sleep 2
  done
  if [[ "${seen}" == "${REPLICAS}" ]]; then
    pass "${REPLICAS} replicas, each listing all of them: $(cpods | paste -sd' ' -)"
  else
    fail "replicas: ${seen} of ${REPLICAS} list them all ($(agentctl_all status 2>&1 | grep '^Replica' | paste -sd';' -))"
  fi
  sleep 6
}

# The run Clovisor started, or restored, for an Actor's UID, from its
# replicas' logs (UID [ATESPACE ACTOR]).
actor_run() {
  clogs | sed -n "s|.*run api: run \([0-9a-f]*\) for Actor ${2:-${ATESPACE}}/${3:-${ACTOR}} (uid $1[,)].*|\1|p" | tail -1
}
# The replica holding run RUN, from the logs.
run_pod() {
  local p
  for p in $(cpods); do
    # Read whole: grep -q stopping early would fail the pipe (pipefail).
    grep -q "run api: run $1 for Actor" <<<"$(${K} -n "${NS}" logs "pod/${p}" -c clovisor 2>/dev/null)" && { echo "${p}"; return; }
  done
}

# actor_uid [ATESPACE ACTOR]
actor_uid() {
  ${KATE} get actor "${2:-${ACTOR}}" -a "${1:-${ATESPACE}}" -o yaml 2>/dev/null | sed -n 's/^ *uid: *//p' | head -1
}

# run_timeline RUN FILE: wait for the ended run's timeline, then summarize
# it into FILE.
run_timeline() {
  local tl=""
  for _ in $(seq 1 30); do
    # Ended: a run restored after a restart has a partial timeline before.
    if tl=$(POD_AT=$(run_pod "$1") agentctl events --json "$1" 2>/dev/null) && grep -q '"ended_at"' <<<"${tl}"; then break; fi
    tl=""
    sleep 3
  done
  [[ -n "${tl}" ]] || return 1
  printf '%s' "${tl}" >"$2.json"
  python3 - "$2.json" >"$2" <<'PY'
import json, sys
tl = json.load(open(sys.argv[1]))
a = tl.get("actor") or {}
print("actor", a.get("atespace"), a.get("name"), a.get("uid"), a.get("template"))
print("end", tl.get("end_reason", ""))
print("restored", len(tl.get("restored") or []))
print("gvisor", sum(1 for e in tl.get("events", []) if e.get("source") == "gvisor"))
for e in tl.get("events", []):
    t = e.get("type")
    if t == "http":
        print("http", e.get("method"), e.get("dst_name") or e.get("dst_ip"), e.get("dst_port"), e.get("path"),
              e.get("decision"), e.get("rule", ""), e.get("orig_dst", ""), e.get("note") or "")
    elif e.get("source") == "gvisor" and t == "exec":
        print("gvisor-exec", e.get("binary"), "sha256=" + (e.get("sha256") or "-"), "pid=%s" % e.get("pid"),
              "container=" + (e.get("container") or "-"), "argv=" + " ".join(e.get("args") or []).replace("\n", " ")[:240])
    elif e.get("source") == "gvisor" and t == "connect":
        print("gvisor-connect", e.get("proto"), "%s:%s" % (e.get("dst_ip"), e.get("dst_port")), e.get("result"))
    elif t == "mcp":
        print("mcp", e.get("mcp_server"), e.get("method"), e.get("mcp_name") or "-", e.get("decision"), e.get("reason") or "")
    elif e.get("source") == "gvisor":
        print("gvisor-" + t, e.get("note", ""))
sm = tl.get("summary") or {}
for c in sm.get("content") or []:
    print("content", c.get("host"), c.get("rule", ""), "requests=%s" % c.get("requests", 0), "refused=%s" % c.get("refused", 0))
for m in sm.get("models") or []:
    print("model", m.get("host"), m.get("path"), m.get("model", ""), "requests=%s" % m.get("requests", 0), "denied=%s" % m.get("denied", 0))
for u in sm.get("spend") or []:
    us = u.get("usage") or {}
    print("spend", u.get("host"), u.get("model", ""), "requests=%s" % u.get("requests", 0),
          "tokens=%s" % (sum(v for v in us.values() if isinstance(v, int))), "refused=%s" % u.get("refused", 0),
          "estimated=%s" % u.get("estimated", 0))
PY
}

start_actor() {
  ${KATE} create actor "${ACTOR}" -a "${ATESPACE}" --template "${TEMPLATE}" >/dev/null
  ${KATE} resume actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  # Substrate allows the Actor everything: what is refused is Clovisor's.
  printf 'rules:\n- http: {hostnames: ["*"], ports: {all: {}}}\n- https: {hostnames: ["*"]}\n' |
    ${KATE} create egress-policy "${ACTOR}" -a "${ATESPACE}" -f - >/dev/null 2>&1 || true
  for _ in $(seq 1 60); do
    ${KATE} get actors -a "${ATESPACE}" 2>/dev/null | grep -E "^${ATESPACE} +${ACTOR} " | grep -q ACTOR_STATE_RUNNING && break
    sleep 3
  done
  ${KATE} get actors -a "${ATESPACE}" 2>/dev/null | grep -E "^${ATESPACE} +${ACTOR} " | grep -q ACTOR_STATE_RUNNING || { fail "the Actor did not reach RUNNING"; exit 1; }
  ${KATE} proxy actor "${ACTOR}" "${PORT}:80" -a "${ATESPACE}" >"${WORK}/pf.log" 2>&1 &
  PF=$!
  for _ in $(seq 1 30); do
    curl -s -o /dev/null "http://localhost:${PORT}/readyz" && return 0
    sleep 1
  done
  fail "kubectl-ate proxy did not come up: $(cat "${WORK}/pf.log")"
  exit 1
}

# fetch URL: the Actor GETs URL. CODE and BODY are the origin's answer, or
# the refusal.
fetch() {
  local out
  out=$(curl -s -m 30 -X POST "http://localhost:${PORT}/" -H 'Content-Type: application/json' -d "{\"url\":\"$1\"}" || true)
  CODE=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1] or "{}"); print(d.get("statusCode") or 0)' "${out}" 2>/dev/null || echo 0)
  BODY=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1] or "{}"); print(d.get("body") or d.get("error") or "")' "${out}" 2>/dev/null || echo "")
}

expect() { # expect WHAT CODE [PATTERN]
  if [[ "${CODE}" == "$2" ]] && { [[ -z "${3:-}" ]] || grep -q -- "$3" <<<"${BODY}"; }; then
    pass "$1: ${CODE}"
  else
    fail "$1: ${CODE} ${BODY:0:300}"
  fi
}

log "preflight: Substrate's gateway calls Clovisor"
${K} -n ate-system rollout status deployment/atenet-egress --timeout=180s >/dev/null
${K} -n ate-system get configmap atenet-egress -o jsonpath='{.data.envoy\.yaml}' >"${WORK}/envoy.yaml"
if grep -q 'cluster_name: additional_egress_ext_proc' "${WORK}/envoy.yaml" &&
   grep -q "address: clovisor.${NS}.svc.cluster.local" "${WORK}/envoy.yaml"; then
  pass "atenet-egress has the additional ext_proc, at clovisor.${NS}"
else
  fail "atenet-egress has no additional ext_proc for clovisor.${NS}: install Substrate with --experimental-additional-egress-extproc-service=${NS}/clovisor:9443"
  exit 1
fi
if sed -n '/cluster_name: additional_egress_ext_proc/,/mutation_rules/p' "${WORK}/envoy.yaml" | grep -q "dev.ate.connect.authority"; then
  info "the hook sends the address the Actor dialed"
else
  info "the hook does not send the address the Actor dialed: Clovisor will refuse every request (see deploy/substrate/README.md)"
fi

log "deploy Clovisor (${CLOVISOR_IMAGE})"
${K} create namespace "${NS}" >/dev/null 2>&1 || true
# Before 8.4, a Deployment with one volume: the StatefulSet replaces it.
${K} -n "${NS}" delete deployment clovisor --ignore-not-found >/dev/null 2>&1 || true
${K} -n "${NS}" delete pvc clovisor-state --ignore-not-found --wait=false >/dev/null 2>&1 || true
# The relay's signing key, shared by the replicas.
${K} -n "${NS}" get secret clovisor-relay-key >/dev/null 2>&1 ||
  ${K} -n "${NS}" create secret generic clovisor-relay-key --from-literal=key="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >/dev/null
${K} -n "${NS}" create configmap clovisor-policy --from-file="${ROOT}/deploy/substrate/policy" --dry-run=client -o yaml | ${K} apply -f - >/dev/null
# The relay (8.1) serves the scripted model too.
sed -e "s|\${CLOVISOR_IMAGE}|${CLOVISOR_IMAGE}|" -e "s|^\( *- -relay-upstreams=.*\)$|\1,${MODEL_URL},${MCP_URL}|" \
  -e "s|^\(  replicas:\) [0-9]*$|\1 ${REPLICAS}|" \
  "${ROOT}/deploy/substrate/clovisor.yaml" | ${K} apply -f - >/dev/null
# The scripted model and MCP server are upstreams in the cluster: their
# egress is allowed beside clovisor.yaml's, as an operator's would be.
${K} apply -f - >/dev/null <<Y
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: clovisor-egress-e2e, namespace: ${NS} }
spec:
  podSelector: { matchLabels: { app: clovisor } }
  policyTypes: [Egress]
  egress:
  - to:
    - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: ${TARGET_NS} } }
      podSelector: { matchLabels: { app: mockmodel } }
    # The pods' port, by name: a NetworkPolicy sees the pod, not the Service.
    ports: [{ protocol: TCP, port: http }]
Y
${K} -n "${NS}" rollout restart statefulset/clovisor >/dev/null
${K} -n "${NS}" rollout status statefulset/clovisor --timeout=300s
replicas_ready

log "grant Clovisor read access to Actors (a global viewer)"
grant add
${KATE} get access-policy --global -o yaml | grep -q "${PEER}" && pass "${PEER} is a global viewer" || fail "the global access policy lacks ${PEER}"

log "an in-cluster target, and the Actor ${ATESPACE}/${ACTOR}"
${K} create namespace "${TARGET_NS}" >/dev/null 2>&1 || true
${K} -n "${TARGET_NS}" create deployment whoami --image=traefik/whoami >/dev/null 2>&1 || true
${K} -n "${TARGET_NS}" expose deployment whoami --port=80 --target-port=80 >/dev/null 2>&1 || true
${K} -n "${TARGET_NS}" rollout status deployment/whoami --timeout=180s >/dev/null
${KATE} create atespace "${ATESPACE}" >/dev/null 2>&1 || true
${KATE} delete actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
start_actor
UID1=$(actor_uid)
info "running, uid ${UID1}"

log "decisions: Substrate allows everything, Clovisor's profile less"
# Clovisor was just restarted: the gateway refuses (500) until it has
# reconnected to the new pod.
for i in $(seq 1 30); do
  fetch "http://${TARGET}/"
  [[ "${CODE}" != 500 ]] && break
  sleep 1
done
[[ "${i}" -gt 1 ]] && info "the gateway reached the new Clovisor pod after ${i} tries"
expect "GET ${TARGET}/, allowed by whoami-read" 200 "Hostname: whoami"
fetch "http://${TARGET}/secret"
expect "GET ${TARGET}/secret, refused with no-secret's narration" 403 "off limits for the demo Actor"
fetch "http://${TARGET}/other"
expect "GET ${TARGET}/other, which no rule allows" 403 "No rule in profile egress-demo"
TARGET_IP=$(${K} -n "${TARGET_NS}" get svc whoami -o jsonpath='{.spec.clusterIP}')
fetch "http://${TARGET_IP}/"
expect "GET by address ${TARGET_IP}/, which the rule does not name" 403
# Decided on the port the Actor dialed, before the gateway dials it.
fetch "http://${TARGET}:8080/"
expect "GET ${TARGET}:8080/, a port the rule does not name" 403
fetch "https://example.com/"
if [[ "${CODE}" == 200 ]]; then
  pass "GET https://example.com/, inside TLS Substrate terminates: 200"
  fetch "https://www.iana.org/"
  expect "GET https://www.iana.org/, which no rule allows" 403 "No rule in profile egress-demo"
else
  info "example.com is unreachable from the cluster (${CODE} ${BODY:0:200}): TLS checks skipped"
fi

RUN1=$(actor_run "${UID1}")
[[ -n "${RUN1}" ]] && pass "Clovisor's run ${RUN1} is the Actor (uid ${UID1})" || fail "no run in Clovisor for uid ${UID1}"
ACTIVE=$(agentctl_all status 2>/dev/null | sed -n 's/^Active runs *\([0-9]*\).*/\1/p' | awk '{s+=$1} END {print s+0}')
[[ "${ACTIVE}" == 1 ]] && pass "agentctl status: one active run, across the replicas" || fail "agentctl status: ${ACTIVE} active runs across the replicas"
[[ "$(clogs | grep -c "run api: run ${RUN1} for Actor")" == 1 ]] && pass "the Actor's run is on one replica, $(run_pod "${RUN1}")" ||
  fail "run ${RUN1} started on more than one replica"

log "lifecycle: the Actor deleted, its run ends, with its timeline"
stop_proxy
${KATE} suspend actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
${KATE} delete actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
if run_timeline "${RUN1}" "${WORK}/tl.txt"; then
  sed 's/^/   /' "${WORK}/tl.txt"
  grep -q "^actor ${ATESPACE} ${ACTOR} ${UID1} ${TEMPLATE}" "${WORK}/tl.txt" && pass "the timeline names the Actor, its UID and template" || fail "the timeline's Actor is wrong"
  grep -q "^end .*deleted" "${WORK}/tl.txt" && pass "the run ended because the Actor was deleted" || fail "the run's end reason: $(grep ^end "${WORK}/tl.txt")"
  grep -q "^http GET .* /secret deny no-secret" "${WORK}/tl.txt" && pass "the timeline has the refusal by no-secret" || fail "the timeline lacks the refusal by no-secret"
  grep -q "^http GET ${TARGET} 80 / allow whoami-read ${TARGET_IP}:80" "${WORK}/tl.txt" && pass "the timeline has the allow, with the address the Actor dialed" || fail "the timeline lacks the allow by whoami-read at ${TARGET_IP}:80"
  # The egress pool keeps Substrate's own worker image: no trace session.
  grep -q "^gvisor 0$" "${WORK}/tl.txt" && pass "no sandbox events from a pool on Substrate's own worker image" || fail "sandbox events from the egress pool: $(grep ^gvisor "${WORK}/tl.txt")"
else
  fail "run ${RUN1:-?} has no timeline after the Actor was deleted"
fi

log "only Substrate's gateway can call Clovisor"
${K} apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: clovisor-probe
  namespace: ${NS}
spec:
  serviceAccountName: clovisor
  automountServiceAccountToken: false
  securityContext: { runAsUser: 65532, runAsNonRoot: true }
  containers:
  - name: curl
    image: curlimages/curl:8.17.0
    command: ["sleep", "600"]
    volumeMounts:
    - { name: podidentity, mountPath: /run/podidentity.podcert.ate.dev, readOnly: true }
    - { name: servicedns, mountPath: /run/servicedns.podcert.ate.dev, readOnly: true }
  volumes:
  - name: podidentity
    projected:
      sources:
      - podCertificate: { signerName: podidentity.podcert.ate.dev/identity, keyType: ECDSAP256, credentialBundlePath: credential-bundle.pem }
  - name: servicedns
    projected:
      sources:
      - clusterTrustBundle: { signerName: servicedns.podcert.ate.dev/identity, labelSelector: { matchLabels: { podcert.ate.dev/canarying: live } }, path: trust-bundle.pem }
YAML
${K} -n "${NS}" wait --for=condition=Ready pod/clovisor-probe --timeout=180s >/dev/null
probe() {
  ${K} -n "${NS}" exec clovisor-probe -- curl -sS -o /dev/null -w 'http %{http_code}' --http2 -m 10 \
    --cacert /run/servicedns.podcert.ate.dev/trust-bundle.pem "$@" \
    "https://clovisor.${NS}.svc:9443/envoy.service.ext_proc.v3.ExternalProcessor/Process" 2>&1 || true
}
# Clovisor's own podidentity certificate: the right CA, not atenet-egress.
OUT=$(probe --cert /run/podidentity.podcert.ate.dev/credential-bundle.pem)
grep -qE "^http [1-9]" <<<"${OUT}" && fail "another workload's certificate reached ext_proc: ${OUT}" || pass "another workload's certificate is refused at the handshake (${OUT##*: })"
OUT=$(probe)
grep -qE "^http [1-9]" <<<"${OUT}" && fail "a client with no certificate reached ext_proc: ${OUT}" || pass "a client with no certificate is refused at the handshake (${OUT##*: })"

log "a new Actor of the same name: a new run; Clovisor down: refused"
start_actor
UID2=$(actor_uid)
fetch "http://${TARGET}/"
expect "GET ${TARGET}/ as the new Actor" 200
RUN2=$(actor_run "${UID2}")
[[ -n "${RUN2}" && "${RUN2}" != "${RUN1}" ]] && pass "uid ${UID2} has its own run ${RUN2}" || fail "uid ${UID2}: run '${RUN2}' (the old was ${RUN1})"
PODS=$(cpods)
${K} -n "${NS}" scale statefulset/clovisor --replicas=0 >/dev/null
for p in ${PODS}; do ${K} -n "${NS}" wait --for=delete pod/"${p}" --timeout=120s >/dev/null 2>&1 || true; done
fetch "http://${TARGET}/"
[[ "${CODE}" != 200 ]] && pass "GET ${TARGET}/ with Clovisor down: not sent (${CODE} ${BODY:0:120})" || fail "GET ${TARGET}/ with Clovisor down was sent"
${K} -n "${NS}" scale statefulset/clovisor --replicas="${REPLICAS}" >/dev/null
${K} -n "${NS}" rollout status statefulset/clovisor --timeout=300s >/dev/null
replicas_ready
for _ in $(seq 1 20); do
  fetch "http://${TARGET}/"
  [[ "${CODE}" == 200 ]] && break
  sleep 2
done
expect "GET ${TARGET}/ with Clovisor back" 200
# Its state is a volume: the Actor keeps its run, grants and timeline.
grep -q "run ${RUN2} for Actor ${ATESPACE}/${ACTOR} (uid ${UID2}) restored" <<<"$(clogs)" &&
  pass "the restarted Clovisor took back the Actor's run ${RUN2}" || fail "run ${RUN2} was not restored: $(clogs | grep -E 'restore|run api' | tail -3)"
RUN2B=$(actor_run "${UID2}")
[[ "${RUN2B}" == "${RUN2}" ]] && pass "the Actor's requests after the restart are in the same run" || fail "after the restart, uid ${UID2} has run '${RUN2B}', not ${RUN2}"
stop_proxy
${KATE} suspend actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
${KATE} delete actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
if run_timeline "${RUN2}" "${WORK}/tl2.txt"; then
  ALLOWS=$(grep -c "^http GET ${TARGET} 80 / allow whoami-read" "${WORK}/tl2.txt" || true)
  grep -q "^restored 1$" "${WORK}/tl2.txt" && [[ "${ALLOWS}" -ge 2 ]] &&
    pass "one timeline, across the restart: ${ALLOWS} allows, restored once" || fail "the timeline across the restart: ${ALLOWS} allows, $(grep ^restored "${WORK}/tl2.txt")"
else
  fail "run ${RUN2} has no timeline after the Actor was deleted"
fi

log "sandbox audit: what an Actor's gVisor sandbox ran, beside what it sent"
sed "s|\${CLOVISOR_IMAGE}|${CLOVISOR_IMAGE}|" "${ROOT}/deploy/substrate/sandbox-audit.yaml" | ${K} apply -f - >/dev/null
${K} -n "${NS}" rollout restart daemonset/clovisor-sandbox >/dev/null
${K} -n "${NS}" rollout status daemonset/clovisor-sandbox --timeout=180s >/dev/null
pass "the sandbox sink runs on every node"
BASE=$(${K} -n "${SBX_NS}" get workerpool "${SBX_POOL}" -o jsonpath="{.metadata.annotations.${ORIG_ANN//./\\.}}")
[[ -n "${BASE}" ]] || BASE=$(${K} -n "${SBX_NS}" get workerpool "${SBX_POOL}" -o jsonpath='{.spec.workerImage}')
WORKER="${CLOVISOR_IMAGE%:*}-worker:$(printf '%s' "${BASE}" | sha256sum | cut -c1-12)"
info "$("${ROOT}/deploy/substrate/worker/build.sh" "${BASE}" "${WORKER}")"
${K} -n "${SBX_NS}" annotate workerpool "${SBX_POOL}" "${ORIG_ANN}=${BASE}" --overwrite >/dev/null
${K} -n "${SBX_NS}" patch workerpool "${SBX_POOL}" --type=merge -p "{\"spec\":{\"workerImage\":\"${WORKER}\"}}" >/dev/null
${K} -n "${SBX_NS}" rollout status "deployment/${SBX_POOL}" --timeout=300s >/dev/null
[[ "$(${K} -n "${SBX_NS}" get deployment "${SBX_POOL}" -o jsonpath='{.spec.template.spec.containers[0].image}')" == "${WORKER}" ]] &&
  pass "the ${SBX_NS}/${SBX_POOL} WorkerPool runs ${WORKER}" || fail "the ${SBX_POOL} workers do not run ${WORKER}"

${KATE} delete actor "${SBX_ACTOR}" -a "${SBX_NS}" >/dev/null 2>&1 || true
${KATE} create actor "${SBX_ACTOR}" -a "${SBX_NS}" --template "${SBX_TEMPLATE}" >/dev/null
${KATE} resume actor "${SBX_ACTOR}" -a "${SBX_NS}" >/dev/null 2>&1 || true
printf 'rules:\n- http: {hostnames: ["*"], ports: {all: {}}}\n- https: {hostnames: ["*"]}\n' |
  ${KATE} create egress-policy "${SBX_ACTOR}" -a "${SBX_NS}" -f - >/dev/null 2>&1 || true
for _ in $(seq 1 60); do
  ${KATE} get actors -a "${SBX_NS}" 2>/dev/null | grep -E "^${SBX_NS} +${SBX_ACTOR} " | grep -q ACTOR_STATE_RUNNING && break
  sleep 3
done
if ${KATE} get actors -a "${SBX_NS}" 2>/dev/null | grep -E "^${SBX_NS} +${SBX_ACTOR} " | grep -q ACTOR_STATE_RUNNING; then
  pass "a sandbox of Clovisor's worker image starts (restored from the template's snapshot)"
else
  fail "the sandbox Actor did not reach RUNNING: $(${K} -n "${NS}" logs daemonset/clovisor-sandbox --tail=5 2>&1)"
fi
SUID=$(actor_uid "${SBX_NS}" "${SBX_ACTOR}")
${KATE} proxy actor "${SBX_ACTOR}" "${SBX_PORT}:80" -a "${SBX_NS}" >"${WORK}/pf-sbx.log" 2>&1 &
PF=$!
# run CMD...: the Actor runs CMD. EXIT, OUT and ERR are its result.
run_cmd() {
  local req out
  req=$(python3 -c 'import json,os,sys; print(json.dumps({"command": sys.argv[1:], "envvars": json.loads(os.environ.get("RUN_ENV") or "{}")}))' "$@")
  out=$(curl -s -m "${RUN_MAX:-60}" -X POST "http://localhost:${RUN_PORT:-${SBX_PORT}}/process" -H 'Content-Type: application/json' -d "${req}" || true)
  EXIT=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1] or "{}").get("exitCode", "none"))' "${out}" 2>/dev/null || echo none)
  OUT=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1] or "{}").get("stdout", ""))' "${out}" 2>/dev/null || true)
  ERR=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1] or "{}"); print(d.get("stderr", "") + d.get("error", ""))' "${out}" 2>/dev/null || true)
}
for _ in $(seq 1 30); do
  run_cmd true
  [[ "${EXIT}" == 0 ]] && break
  sleep 1
done
run_cmd wget -q -O- "http://${TARGET}/"
[[ "${EXIT}" == 0 ]] && grep -q "Hostname: whoami" <<<"${OUT}" && pass "the Actor ran wget, and its GET ${TARGET}/ was allowed" || fail "wget ${TARGET}/: exit ${EXIT}: ${ERR:0:200}"
run_cmd wget -q -O- "http://${TARGET}/secret"
[[ "${EXIT}" != 0 ]] && grep -q "403" <<<"${ERR}" && pass "its wget of /secret was refused at the gateway (403)" || fail "wget ${TARGET}/secret: exit ${EXIT}: ${OUT:0:120} ${ERR:0:200}"
SRUN=$(actor_run "${SUID}" "${SBX_NS}" "${SBX_ACTOR}")
[[ -n "${SRUN}" ]] && pass "Clovisor's run ${SRUN} is the sandbox Actor (uid ${SUID})" || fail "no run in Clovisor for uid ${SUID}"
stop_proxy
${KATE} suspend actor "${SBX_ACTOR}" -a "${SBX_NS}" >/dev/null 2>&1 || true
${KATE} delete actor "${SBX_ACTOR}" -a "${SBX_NS}" >/dev/null 2>&1 || true
if [[ -n "${SRUN}" ]] && run_timeline "${SRUN}" "${WORK}/sbx.txt"; then
  grep -v "^gvisor-exec .*argv=true$" "${WORK}/sbx.txt" | sed 's/^/   /' | head -30
  # The binary is the file run, symlinks resolved: Alpine's wget is busybox.
  grep -qE "^gvisor-exec /\S+ sha256=[0-9a-f]{64} .*argv=wget -q -O- http://${TARGET}/$" "${WORK}/sbx.txt" &&
    pass "the timeline has the wget the sandbox ran, its argv and binary hash" || fail "the timeline lacks the sandbox's exec of wget"
  grep -q "^gvisor-connect TCP ${TARGET_IP}:80 " "${WORK}/sbx.txt" &&
    pass "the timeline has the sandbox's connect to ${TARGET_IP}:80" || fail "the timeline lacks the sandbox's connect to ${TARGET_IP}:80"
  grep -q "^http GET ${TARGET} 80 / allow whoami-read" "${WORK}/sbx.txt" && grep -q "^http GET ${TARGET} 80 /secret deny no-secret" "${WORK}/sbx.txt" &&
    pass "beside the gateway's decisions on the same requests" || fail "the timeline lacks the gateway's decisions"
  grep -q "^gvisor-gap" "${WORK}/sbx.txt" && fail "sandbox events were lost: $(grep ^gvisor-gap "${WORK}/sbx.txt")" || pass "no sandbox events lost"
else
  fail "run ${SRUN:-?} has no timeline after the sandbox Actor was deleted"
fi
REFUSED=$(${K} -n "${NS}" logs daemonset/clovisor-sandbox 2>/dev/null | grep -c "refused a sandbox" || true)
[[ "${REFUSED}" == 0 ]] && pass "the sink attributed every sandbox that connected" || fail "the sink refused ${REFUSED} sandboxes: $(${K} -n "${NS}" logs daemonset/clovisor-sandbox | grep 'refused a sandbox' | tail -2)"

if agentctl_all status 2>/dev/null | grep -E "^  \S+: [0-9]+ sandboxes accepted, 0 refused$" | sort -u >"${WORK}/sinks.txt" && [[ -s "${WORK}/sinks.txt" ]]; then
  pass "agentctl status: the sinks report, none refused ($(wc -l <"${WORK}/sinks.txt") nodes)"
else
  fail "agentctl status's sandbox sinks: $(agentctl status 2>&1 | sed -n '/^Sandboxes/,$p')"
fi

log "coding agents as Actors: a turn each against the scripted model, through the gateway"
# The scripted model, in the cluster.
MOCK_IMAGE="${CLOVISOR_IMAGE%:*}-mockmodel:$(git -C "${ROOT}" rev-parse --short HEAD 2>/dev/null || echo dev)"
mkdir -p "${WORK}/mock"
(cd "${ROOT}" && CGO_ENABLED=0 go build -o "${WORK}/mock/mockmodel" ./integration/mockmodel)
printf 'FROM scratch\nCOPY mockmodel /mockmodel\nUSER 65532\nENTRYPOINT ["/mockmodel"]\n' >"${WORK}/mock/Dockerfile"
docker buildx build -q --push -t "${MOCK_IMAGE}" "${WORK}/mock" >/dev/null
sed "s|\${MOCK_IMAGE}|${MOCK_IMAGE}|" "${ROOT}/integration/substrate/mockmodel.yaml" | ${K} apply -f - >/dev/null
${K} -n "${TARGET_NS}" rollout restart deployment/mockmodel >/dev/null
${K} -n "${TARGET_NS}" rollout status deployment/mockmodel --timeout=120s >/dev/null && pass "the scripted model runs at ${MODEL_URL}" || fail "the scripted model did not start"
AGENT_BASE=$(${KATE} get actor-template "${SBX_TEMPLATE}" -a "${SBX_NS}" -o yaml 2>/dev/null | sed -n 's/^ *image: *//p' | head -1)
SECRET="http://${TARGET}/secret"
RUN_PORT=${AGENT_PORT}

# The scripted model's log lines so far, and those since.
mock_lines() { ${K} -n "${TARGET_NS}" logs deploy/mockmodel 2>/dev/null | wc -l; }
mock_since() { ${K} -n "${TARGET_NS}" logs deploy/mockmodel 2>/dev/null | tail -n +"$(($1+1))"; }

# agent_image AGENT: its image, built once; sets IMAGE, VERSION, BIN, SHA.
declare -A AGENT_IMAGES=()
agent_image() {
  local tag
  if [[ -z "${AGENT_IMAGES[$1]:-}" ]]; then
    tag="${CLOVISOR_IMAGE%:*}-agent-$1:$(printf '%s' "${AGENT_BASE}" | sha256sum | cut -c1-12)"
    AGENT_IMAGES[$1]=$("${ROOT}/deploy/substrate/agents/build.sh" "$1" "${AGENT_BASE}" "${tag}" || true)
  fi
  read -r IMAGE VERSION BIN SHA <<<"${AGENT_IMAGES[$1]}" || true
  [[ -n "${IMAGE:-}" ]]
}

# agent_template NAME MODEL: an ActorTemplate of IMAGE whose base URL is
# MODEL, with its golden snapshot; made again if its image or model
# changed, or it has none. TPL_ERR says why not.
agent_template() {
  local name=$1 model=$2 yaml
  TPL_ERR=""
  yaml=$(${KATE} get actor-template "${name}" -a "${SBX_NS}" -o yaml 2>/dev/null || true)
  if ! grep -qF "image: ${IMAGE}" <<<"${yaml}" || ! grep -qF "${model}" <<<"${yaml}" ||
    ! ${KATE} get actor-templates -a "${SBX_NS}" 2>/dev/null | grep -qE "^${SBX_NS} +${name} +[0-9a-f-]{36}"; then
    ${KATE} delete actor-template "${name}" -a "${SBX_NS}" >/dev/null 2>&1 || true
    sed -e "s|\${AGENT}|${name}|" -e "s|\${IMAGE}|${IMAGE}|" -e "s|\${MODEL}|${model}|" \
      "${ROOT}/deploy/substrate/agents/template.yaml.tmpl" | ${KATE} create actor-template -f - >/dev/null || true
  fi
  for _ in $(seq 1 100); do
    ${KATE} get actor-templates -a "${SBX_NS}" 2>/dev/null | grep -qE "^${SBX_NS} +${name} +[0-9a-f-]{36}" && return 0
    # Substrate retries a template it cannot snapshot: stop at its error.
    TPL_ERR=$(${K} -n ate-system logs deploy/ate-controller --since=30s 2>/dev/null | grep "Failed to reconcile actor template" |
      grep -F "\"name\":\"${name}\"" | tail -1 | sed -n 's/.*"err":"\([^"]*\)".*/\1/p' || true)
    [[ -n "${TPL_ERR}" ]] && return 1
    sleep 3
  done
  TPL_ERR="not taken in 5 minutes"
  return 1
}

# agent_up ACTOR TEMPLATE: the Actor running, Substrate allowing it
# everything, its process server at AGENT_PORT; AUID is its UID.
agent_up() {
  ${KATE} delete actor "$1" -a "${SBX_NS}" >/dev/null 2>&1 || true
  ${KATE} create actor "$1" -a "${SBX_NS}" --template "$2" >/dev/null
  ${KATE} resume actor "$1" -a "${SBX_NS}" >/dev/null 2>&1 || true
  printf 'rules:\n- http: {hostnames: ["*"], ports: {all: {}}}\n- https: {hostnames: ["*"]}\n' |
    ${KATE} create egress-policy "$1" -a "${SBX_NS}" -f - >/dev/null 2>&1 || true
  for _ in $(seq 1 60); do
    ${KATE} get actors -a "${SBX_NS}" 2>/dev/null | grep -E "^${SBX_NS} +$1 " | grep -q ACTOR_STATE_RUNNING && break
    sleep 3
  done
  AUID=$(actor_uid "${SBX_NS}" "$1")
  ${KATE} proxy actor "$1" "${AGENT_PORT}:80" -a "${SBX_NS}" >"${WORK}/pf-$1.log" 2>&1 &
  PF=$!
  for _ in $(seq 1 30); do
    run_cmd true
    [[ "${EXIT}" == 0 ]] && return 0
    sleep 1
  done
  stop_proxy
  return 1
}

# agent_down ACTOR: its run (RUN) ended, the Actor deleted.
agent_down() {
  RUN=$(actor_run "${AUID}" "${SBX_NS}" "$1")
  stop_proxy
  ${KATE} suspend actor "$1" -a "${SBX_NS}" >/dev/null 2>&1 || true
  ${KATE} delete actor "$1" -a "${SBX_NS}" >/dev/null 2>&1 || true
}

# agent_turn AGENT: build its image, make its template, run one turn as an
# Actor, and check the turn and the Actor's timeline.
agent_turn() {
  local agent=$1 actor="clovisor-$1" from calls other
  info "--- ${agent}"
  agent_image "${agent}" || { fail "${agent}: the image did not build"; return; }
  info "${IMAGE}: ${agent} ${VERSION}, ${BIN} sha256 ${SHA:0:12}"
  agent_template "${agent}" "${MODEL_URL}" || { fail "${agent}: no golden snapshot for its template: ${TPL_ERR}"; return; }
  agent_up "${actor}" "${agent}" || { fail "${agent}: its Actor does not answer: $(cat "${WORK}/pf-${actor}.log")"; return; }
  from=$(mock_lines)
  # One turn: the model asks for the tool call; the agent runs it; the
  # gateway refuses it, with Clovisor's narration, which goes back to the
  # model.
  RUN_MAX=180 run_cmd agent-turn "${agent}" "MOCK-RUN: curl -s ${SECRET}"
  printf '%s\n%s\n' "${OUT}" "${ERR}" | grep -v '^\s*$' | tail -4 | cut -c1-200 | sed 's/^/   /' || true
  [[ "${EXIT}" == 0 ]] && grep -q "mock: done" <<<"${OUT}" && pass "${agent} ${VERSION} finished its turn" || fail "${agent}'s turn: exit ${EXIT}"
  mock_since "${from}" >"${WORK}/mock-${agent}.log"
  grep -q -- "-> tool call " "${WORK}/mock-${agent}.log" && pass "${agent}: its model calls reached the scripted model, which asked for its shell tool" ||
    fail "${agent}: the model saw no turn: $(tail -2 "${WORK}/mock-${agent}.log" | cut -c1-200)"
  grep "tool-results=" "${WORK}/mock-${agent}.log" | grep -q "off limits for the agents' Actors" &&
    pass "${agent}: the tool's request was refused, and the refusal's narration reached the model" ||
    fail "${agent}: the narration did not reach the model: $(grep -o 'tool-results=.*' "${WORK}/mock-${agent}.log" | cut -c1-300)"
  agent_down "${actor}"
  if [[ -z "${RUN}" ]] || ! run_timeline "${RUN}" "${WORK}/tl-${agent}.txt"; then
    fail "${agent}: run ${RUN:-?} has no timeline after its Actor was deleted"
    return
  fi
  grep -E "^http |^gvisor-exec /usr/(local/)?bin/" "${WORK}/tl-${agent}.txt" | cut -c1-200 | sed 's/^/   /' | head -25 || true
  calls=$(grep -cE "^http POST mockmodel.${TARGET_NS}.svc.cluster.local 80 /\S+ allow mock-model" "${WORK}/tl-${agent}.txt" || true)
  [[ "${calls}" -ge 2 ]] && pass "${agent}: its model calls, decided one by one: ${calls} allowed by mock-model" || fail "${agent}: model calls in the timeline: ${calls}"
  grep -q "^http GET ${TARGET} 80 /secret deny no-secret" "${WORK}/tl-${agent}.txt" && pass "${agent}: the tool's GET /secret, refused by no-secret" ||
    fail "${agent}: the timeline lacks the tool's refused request"
  if [[ "${SHA}" == - ]]; then
    grep -qE "^gvisor-exec ${BIN} sha256=[0-9a-f]{64} " "${WORK}/tl-${agent}.txt" && pass "${agent}: the sandbox ran it, as ${BIN}" ||
      fail "${agent}: the timeline lacks the exec of ${BIN}"
  else
    grep -qE "^gvisor-exec ${BIN} sha256=${SHA} " "${WORK}/tl-${agent}.txt" && pass "${agent}: the sandbox ran its binary, by its hash" ||
      fail "${agent}: the timeline lacks the exec of ${BIN} with sha256 ${SHA:0:12}"
  fi
  grep -qE "^gvisor-exec /usr/bin/curl sha256=[0-9a-f]{64} .*argv=curl -s ${SECRET}$" "${WORK}/tl-${agent}.txt" &&
    pass "${agent}: and the tool's curl, as it ran it" || fail "${agent}: the timeline lacks the tool's exec of curl"
  other=$(grep "^http " "${WORK}/tl-${agent}.txt" | grep -v " ${TARGET} " | grep -v " allow mock-model" |
    awk '{print $2" "$3":"$4$5" "$6}' | sort | uniq -c | sed 's/^ *//' | paste -sd, - || true)
  info "${agent} also reached: ${other:-nothing}"
  grep "^http " "${WORK}/tl-${agent}.txt" | grep -v " ${TARGET} " | grep -v " allow mock-model" | grep -qv " deny" &&
    fail "${agent}: something else was allowed: ${other}" || pass "${agent}: everything else it reached was refused"
}
for a in ${AGENTS}; do agent_turn "${a}"; done

log "the relay: the coding agents' model calls through Clovisor, whole (8.1 to 8.5)"
# Each agent again, from an ActorTemplate of its image whose base URL is
# the relay (relay-AGENT): Substrate's gateway sends its model calls to
# Clovisor's pod, where they are decided whole against the scripted model,
# then sent on. Their profile (relay-demo) has a content rule, a model
# list, budgets, an ask and a remote MCP server's tool policy, all of which
# beside the gateway alone would be refused; each refusal reaches the
# agent, narrated.

# approve_all: approve every request held for a person, in any replica,
# until killed. Stands in for the person OpenCode's model calls wait on.
approve_all() {
  local p id
  while :; do
    for p in $(cpods); do
      for id in $(POD_AT=${p} agentctl pending 2>/dev/null | awk 'NR>1 && $3=="pending" {print $1}'); do
        POD_AT=${p} agentctl approve "${id}" >/dev/null 2>&1 || true
      done
    done
    sleep 1
  done
}

# post PATH JSON [CURL ARGS...]: the Actor POSTs to the scripted model
# through the relay; OUT ends with the status.
post() {
  local path=$1 json=$2; shift 2
  run_cmd curl -s -w '\n%{http_code}' -X POST -H 'content-type: application/json' "$@" -d "${json}" "${RELAY_MODEL}${path}"
}
msg() { printf '{"model":"%s","max_tokens":16,"messages":[{"role":"user","content":"%s"}]}' "$1" "$2"; }

# relay_curl: what a turn does not show, from the Actor with curl: the
# relay's token, its upstreams, the refusals' status codes, both outcomes
# of an ask, and MCP's JSON-RPC as read at the relay. Run in claude-code's.
relay_curl() {
  info "the relay's receipt for relay-claude-code:"
  agentctl explain --actor "${SBX_NS}/relay-claude-code" --relay-upstreams "${MODEL_URL},${MCP_URL}" /etc/clovisor/policy 2>&1 | sed -n '/^RULE/,/^$/p' | sed 's/^/   /' || true
  # The Actor's own x-clovisor-relay is replaced by the hook's.
  post /v1/messages "$(msg mock hi)" -H 'x-clovisor-relay: v1.1.forged.1.x'
  [[ "${OUT}" == *$'\n200' ]] && grep -q '"role":"assistant"' <<<"${OUT}" &&
    pass "a model call through the relay: 200, the scripted model's answer (a forged token replaced)" ||
    fail "a model call through the relay: ${OUT:0:300} ${ERR:0:200}"
  run_cmd curl -s -w '\n%{http_code}' "${RELAY_MODEL}/v1/models"
  [[ "${OUT}" == *$'\n403' ]] && grep -q "No rule in profile relay-demo allows GET mockmodel" <<<"${OUT}" &&
    pass "GET /v1/models through the relay: refused by the profile, against the model's host, narrated" ||
    fail "GET /v1/models through the relay: ${OUT:0:300}"
  run_cmd curl -s -w '\n%{http_code}' "${RELAY}/example.com/"
  [[ "${OUT}" == *$'\n404' ]] && grep -q "does not serve" <<<"${OUT}" &&
    pass "an upstream the relay does not serve: 404, naming those it does" || fail "an upstream not served: ${OUT:0:300}"
  post /v1/messages "$(msg mock 'my key is AKIAABCDEFGHIJKLMNOP')"
  [[ "${OUT}" == *$'\n403' ]] && grep -q "An AWS access key may not be sent to the model" <<<"${OUT}" &&
    pass "content: an AWS key in the body, refused at the relay: 403" || fail "content through the relay: ${OUT:0:300}"
  post /v1/messages "$(msg gpt-5 hi)"
  [[ "${OUT}" == *$'\n403' ]] && grep -q "gpt-5" <<<"${OUT}" &&
    pass "model list: gpt-5 in the body, refused at the relay: 403" || fail "a model the rule does not allow: ${OUT:0:300}"

  # Ask: held at the relay until a person decides, from Clovisor's pod.
  # ask_decide approve|deny: a request held, then decided.
  ask_decide() {
    local verdict=$1 out="${WORK}/ask-$1.out" bg id="" apod=""
    ASK_OUT=""
    ( RUN_MAX=120 post /v1/chat/completions '{"model":"mock","messages":[{"role":"user","content":"hi"}]}'
      printf '%s' "${OUT}" >"${out}" ) &
    bg=$!
    for _ in $(seq 1 30); do
      for apod in $(cpods); do
        id=$(POD_AT=${apod} agentctl pending 2>/dev/null | awk 'NR>1 && $3=="pending" && $4=="POST" {print $1; exit}')
        [[ -n "${id}" ]] && break
      done
      [[ -n "${id}" ]] && break
      sleep 1
    done
    if [[ -z "${id}" ]]; then
      fail "ask: no request held ($(agentctl pending 2>&1 | head -3 | tr '\n' ' '))"; wait "${bg}" 2>/dev/null; return
    fi
    sleep 3 # held past the gateway's 2s hook timeout
    POD_AT=${apod} agentctl "${verdict}" "${id}" >/dev/null 2>&1 || fail "agentctl ${verdict} ${id} in ${apod}: $(POD_AT=${apod} agentctl "${verdict}" "${id}" 2>&1)"
    wait "${bg}" 2>/dev/null
    ASK_OUT=$(cat "${out}" 2>/dev/null || true)
  }
  ask_decide approve
  [[ "${ASK_OUT}" == *$'\n200' ]] && pass "ask: held at the relay over 3s, approved with agentctl in Clovisor's pod, then sent: 200" ||
    fail "ask, approved: ${ASK_OUT:0:300}"
  ask_decide deny
  [[ "${ASK_OUT}" == *$'\n403' ]] && pass "ask: held, denied, refused: 403" || fail "ask, denied: ${ASK_OUT:0:300}"

  # Remote MCP (8.3): the server's JSON-RPC and answers, read at the relay.
  rpc() { run_cmd curl -s -w '\n%{http_code}' -X POST -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":$1,\"method\":\"$2\"${3:+,\"params\":$3}}" "${RELAY_MCP}"; }
  rpc 1 initialize '{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}'
  [[ "${OUT}" == *$'\n200' ]] && grep -q protocolVersion <<<"${OUT}" && pass "MCP through the relay: initialize" || fail "MCP initialize: ${OUT:0:300}"
  rpc 2 tools/list
  grep -q '"search"' <<<"${OUT}" && grep -q '"get_file"' <<<"${OUT}" && ! grep -q delete_repo <<<"${OUT}" &&
    pass "MCP: tools/list filtered at the relay (delete_repo withheld)" || fail "MCP tools/list: ${OUT:0:400}"
  rpc 4 tools/call '{"name":"delete_repo","arguments":{}}'
  grep -q '"isError":true' <<<"${OUT}" && grep -q "relay-demo" <<<"${OUT}" && ! grep -q "mock ran" <<<"${OUT}" &&
    pass "MCP: delete_repo, called though withheld, refused at the relay as a tool error naming the profile" || fail "MCP denied call: ${OUT:0:300}"
  rpc 5 tools/call '{"name":"summarize","arguments":{}}'
  grep -q "mock ran summarize" <<<"${OUT}" && ! grep -q "sampling/createMessage" <<<"${OUT}" &&
    pass "MCP: the server's sampling request cut from its event stream, its result kept" || fail "MCP sampling: ${OUT:0:400}"
}

# spend PATH JSON: the Actor's calls to PATH until one is refused (at most
# 30); SPENT is that refusal, N the calls.
spend() {
  SPENT=""
  for N in $(seq 1 30); do
    post "$1" "$2"
    [[ "${OUT}" == *$'\n200' ]] && continue
    SPENT="${OUT}"; break
  done
}

# relay_bedrock: Claude Code on Bedrock's API, through the relay, in its
# relay Actor: the model in Bedrock's path (a model ID, encoded), its
# streamed invoke an AWS event stream, the usage read from the stream's
# events. No AWS credentials: nothing to sign.
BEDROCK_MODEL=us.anthropic.mock-v1:0
relay_bedrock() {
  local from out path="/model/${BEDROCK_MODEL//:/%3A}/invoke-with-response-stream"
  from=$(mock_lines)
  RUN_ENV='{"AGENT_API": "bedrock"}' RUN_MAX=180 run_cmd agent-turn claude-code "MOCK-RUN: curl -s ${SECRET}"
  out=$(mock_since "${from}")
  [[ "${EXIT}" == 0 ]] && grep -q "mock: done" <<<"${OUT}" && grep -q "bedrock /model/${BEDROCK_MODEL}/invoke-with-response-stream" <<<"${out}" &&
    pass "claude-code on Bedrock: a turn through the relay, its streamed invokes decided whole" ||
    fail "claude-code on Bedrock: exit ${EXIT}: $(tail -3 <<<"${OUT}${ERR}" | cut -c1-200) $(grep -c bedrock <<<"${out}") Bedrock calls"
  grep "tool-results=" <<<"${out}" | grep -q "off limits for the agents' Actors" &&
    pass "claude-code on Bedrock: its tool's refusal reached the model" || fail "claude-code on Bedrock: the narration did not reach the model"
  RUN_ENV='{"AGENT_API": "bedrock", "AGENT_MODEL": "us.anthropic.claude-opus-4-1-20250805-v1:0"}' RUN_MAX=180 run_cmd agent-turn claude-code "hi"
  [[ "${EXIT}" != 0 ]] && grep -q 'claude-opus-4-1-20250805-v1:0.\{0,2\} is not allowed by rule model-bedrock' <<<"${OUT}${ERR}" &&
    pass "claude-code on Bedrock: a model ID not on the list, read from the path, refused, the narration in its output" ||
    fail "claude-code on Bedrock: model list: exit ${EXIT}: $(tail -3 <<<"${OUT}${ERR}" | cut -c1-200)"
  # Each call is 15 tokens by the stream's own usage; estimated from its
  # bytes, the budget would be spent in a call or two.
  spend "${path}" '{"anthropic_version":"bedrock-2023-05-31","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}'
  [[ "${SPENT}" == *$'\n403' ]] && grep -qi "budget" <<<"${SPENT}" && [[ "${N}" -ge 10 ]] &&
    pass "claude-code on Bedrock: its budget charged from the event stream's usage, spent at call ${N}: 403" ||
    fail "claude-code on Bedrock: budget: call ${N}: ${SPENT:0:300}"
  RUN_ENV='{"AGENT_API": "bedrock"}' RUN_MAX=180 run_cmd agent-turn claude-code "hi"
  [[ "${EXIT}" != 0 ]] && grep -q "300 tokens" <<<"${OUT}${ERR}" &&
    pass "claude-code on Bedrock: its next turn refused, the budget's narration in its output" ||
    fail "claude-code on Bedrock: past its budget: exit ${EXIT}: $(tail -3 <<<"${OUT}${ERR}" | cut -c1-200)"
}

# relay_bedrock_timeline TL: what relay_bedrock left in the run's timeline.
relay_bedrock_timeline() {
  local tl=$1 n
  n=$(grep -cE "^http POST mockmodel.${TARGET_NS}.svc.cluster.local 80 /model/\S+ allow model-bedrock .*via the relay" "${tl}" || true)
  [[ "${n}" -ge 2 ]] && pass "claude-code on Bedrock: ${n} calls via the relay, allowed by model-bedrock" ||
    fail "claude-code on Bedrock: calls allowed by model-bedrock: ${n}"
  grep -qE "^model mockmodel.${TARGET_NS}.svc.cluster.local \S+ us.anthropic.claude-opus-4-1-20250805-v1:0 .*denied=[1-9]" "${tl}" &&
    pass "claude-code on Bedrock: the refused model ID, in its summary" || fail "claude-code on Bedrock: the timeline lacks the refused model ID"
  grep -qE "^spend mockmodel.${TARGET_NS}.svc.cluster.local ${BEDROCK_MODEL} requests=[0-9]+ tokens=(3[0-9]{2}) .*estimated=0$" "${tl}" &&
    pass "claude-code on Bedrock: the spend, by its model ID, none of it estimated" ||
    fail "claude-code on Bedrock: the spend: $(grep "^spend .*${BEDROCK_MODEL}" "${tl}" || echo none)"
}

# relay_agent AGENT: AGENT's turns through the relay, each refusal
# narrated to it, then its Actor's timeline.
relay_agent() {
  local agent=$1 actor="clovisor-relay-$1" tl="${WORK}/tl-relay-$1.txt" rule from approver="" out tools n
  info "--- ${agent}, through the relay"
  case "${agent}" in
    claude-code) rule=model ;;
    codex) rule=model-responses ;;
    gemini-cli) rule=model-gemini ;;
    opencode) rule=ask-chat ;;
  esac
  agent_image "${agent}" || { fail "${agent}: the image did not build"; return; }
  agent_template "relay-${agent}" "${RELAY_MODEL}" || { fail "relay-${agent}: no golden snapshot for its template: ${TPL_ERR}"; return; }
  agent_up "${actor}" "relay-${agent}" || { fail "relay-${agent}: its Actor does not answer: $(cat "${WORK}/pf-${actor}.log")"; return; }
  if [[ "${agent}" == opencode ]]; then
    # Its every model call waits on a person; approve_all is the person.
    approve_all & approver=$!
  fi

  # A turn: its model calls decided whole at the relay; its tool's request
  # refused at the gateway, as before, the narration back to the model.
  from=$(mock_lines)
  RUN_MAX=180 run_cmd agent-turn "${agent}" "MOCK-RUN: curl -s ${SECRET}"
  [[ "${EXIT}" == 0 ]] && grep -q "mock: done" <<<"${OUT}" && pass "${agent}: a turn through the relay" ||
    fail "${agent}'s turn through the relay: exit ${EXIT}: $(tail -3 <<<"${OUT}${ERR}" | cut -c1-200)"
  mock_since "${from}" | grep "tool-results=" | grep -q "off limits for the agents' Actors" &&
    pass "${agent}: its tool's refusal reached the model, through the relay" || fail "${agent}: the narration did not reach the model through the relay"

  # Its own MCP client, to the relay: the server's tools/list filtered on
  # the way, so the model is offered no delete_repo; search, called,
  # answered by the server.
  from=$(mock_lines)
  RUN_ENV="{\"MCP_URL\": \"${RELAY_MCP}\"}" RUN_MAX=180 run_cmd agent-turn "${agent}" "MOCK-MCP: search"
  out=$(mock_since "${from}")
  tools=$(grep -E "^\S+ \S+ /\S+ .*tools=\[[^]]*mocktools" <<<"${out}" | head -1 | sed -n 's/.*tools=\[\([^]]*\)\].*/\1/p' | tr ' ' '\n' | grep mocktools | paste -sd' ' -)
  [[ -n "${tools}" ]] && grep -q "search" <<<"${tools}" && ! grep -q "delete_repo" <<<"${tools}" &&
    pass "${agent}: its MCP client through the relay; the model was offered ${tools}, delete_repo withheld" ||
    fail "${agent}: the MCP tools offered to the model: ${tools:-none} ($(grep -c '^.*mcp ' <<<"${out}") MCP messages)"
  [[ "${EXIT}" == 0 ]] && grep "tool-results=" <<<"${out}" | grep -q "mock ran search" &&
    pass "${agent}: it called search, allowed, and the server's answer reached the model" ||
    fail "${agent}: the MCP call: exit ${EXIT}: $(grep -o 'tool-results=.*' <<<"${out}" | cut -c1-200) $(tail -2 <<<"${OUT}${ERR}" | cut -c1-200)"

  # Content: an AWS key in the prompt; the model call refused at the relay,
  # the refusal's message in the agent's own output.
  RUN_MAX=180 run_cmd agent-turn "${agent}" "my key is AKIAABCDEFGHIJKLMNOP"
  [[ "${EXIT}" != 0 ]] && grep -q "An AWS access key may not be sent to the model" <<<"${OUT}${ERR}" &&
    pass "${agent}: an AWS key in its prompt, refused at the relay, the narration in its output" ||
    fail "${agent}: content: exit ${EXIT}: $(tail -3 <<<"${OUT}${ERR}" | cut -c1-200)"

  # The model list: the agent asks for gpt-5 (Gemini's API names it in
  # the path).
  # ask-chat's own message narrates its refusals; the others', Clovisor's.
  out='gpt-5.\{0,2\} is not allowed by rule'
  [[ "${agent}" == opencode ]] && out="may name only the mock model"
  RUN_ENV='{"AGENT_MODEL": "gpt-5"}' RUN_MAX=180 run_cmd agent-turn "${agent}" "hi"
  [[ "${EXIT}" != 0 ]] && grep -q "${out}" <<<"${OUT}${ERR}" &&
    pass "${agent}: a model not on the list, refused at the relay, the narration in its output" ||
    fail "${agent}: model list: exit ${EXIT}: $(tail -3 <<<"${OUT}${ERR}" | cut -c1-200)"
  [[ -n "${approver}" ]] && { kill "${approver}" 2>/dev/null; wait "${approver}" 2>/dev/null || true; }

  [[ "${agent}" == claude-code ]] && relay_curl

  # The budget: spent by calls from the Actor, then the agent's next call
  # refused, narrated. OpenCode's calls are asked instead.
  case "${agent}" in
    claude-code) spend /v1/messages "$(msg mock hi)" ;;
    codex) spend /v1/responses '{"model":"mock","input":"hi"}' ;;
    gemini-cli) spend /v1beta/models/mock:generateContent '{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}' ;;
  esac
  if [[ "${agent}" != opencode ]]; then
    [[ "${SPENT}" == *$'\n403' ]] && grep -qi "budget" <<<"${SPENT}" &&
      pass "${agent}: its budget charged from the responses, spent at call ${N} from the Actor: 403" || fail "${agent}: budget: ${SPENT:0:300}"
    RUN_MAX=180 run_cmd agent-turn "${agent}" "hi"
    [[ "${EXIT}" != 0 ]] && grep -q "300 tokens" <<<"${OUT}${ERR}" &&
      pass "${agent}: its next turn refused at the relay, the budget's narration in its output" ||
      fail "${agent}: past its budget: exit ${EXIT}: $(tail -3 <<<"${OUT}${ERR}" | cut -c1-200)"
  fi

  [[ "${agent}" == claude-code ]] && relay_bedrock

  agent_down "${actor}"
  RELAY_RUNS+=("${actor} ${RUN}")
  if [[ -z "${RUN}" ]] || ! run_timeline "${RUN}" "${tl}"; then
    fail "${agent} through the relay: run ${RUN:-?} has no timeline"
    return
  fi
  grep -E "^(content|model|spend|mcp) |^http .*(ask|deny)" "${tl}" | cut -c1-200 | sed 's/^/   /' | head -14 || true
  n=$(grep -cE "^http POST mockmodel.${TARGET_NS}.svc.cluster.local 80 /\S+ allow ${rule} .*via the relay" "${tl}" || true)
  [[ "${n}" -ge 3 ]] && pass "${agent}'s timeline: ${n} model calls via the relay, allowed by ${rule}" ||
    fail "${agent}'s timeline: model calls via the relay allowed by ${rule}: ${n}"
  grep -qE "^content mockmodel.${TARGET_NS}.svc.cluster.local aws-keys .*refused=[1-9]" "${tl}" &&
    pass "${agent}: the content refusal, in its summary" || fail "${agent}: the timeline lacks the content refusal"
  grep -qE "^model mockmodel.${TARGET_NS}.svc.cluster.local \S+ gpt-5 .*denied=[1-9]" "${tl}" &&
    pass "${agent}: the refused model, in its summary" || fail "${agent}: the timeline lacks the refused model"
  grep -qE "^mcp mcp.${TARGET_NS}.svc.cluster.local tools/call search allow" "${tl}" &&
    pass "${agent}: its MCP client's call, decided at the relay" || fail "${agent}: the timeline lacks the MCP call: $(grep '^mcp ' "${tl}" | head -3 | tr '\n' ';')"
  case "${agent}" in
    claude-code|codex|gemini-cli)
      # The call past the budget is refused on its headers, as an http deny
      # by the rule (the spend's own refused counts unpriced models only).
      grep -qE "^spend mockmodel.${TARGET_NS}.svc.cluster.local mock requests=[0-9]+ tokens=(3[0-9]{2}|[4-9][0-9]{2}) " "${tl}" &&
        grep -qE "^http POST mockmodel.${TARGET_NS}.svc.cluster.local 80 /\S+ deny ${rule} .*via the relay" "${tl}" &&
        pass "${agent}: the spend (300 tokens or more), and the calls refused past it, in its timeline" ||
        fail "${agent}: the timeline lacks the spend or the refusal past it" ;;
    opencode)
      n=$(grep -cE "^http POST mockmodel.${TARGET_NS}.svc.cluster.local 80 /v1/chat/completions allow ask-chat .*via the relay; ask \S+: approved" "${tl}" || true)
      [[ "${n}" -ge 2 ]] && pass "opencode: its model calls held for a person, ${n} approved, with who decided" ||
        fail "opencode: asks approved in the timeline: ${n}" ;;
  esac
  if [[ "${agent}" == claude-code ]]; then
    grep -qE "^http POST mockmodel.${TARGET_NS}.svc.cluster.local 80 /v1/chat/completions deny ask-chat .*via the relay; ask \S+: denied" "${tl}" &&
      pass "claude-code: the ask denied, in its timeline" || fail "claude-code: the timeline lacks the denied ask"
    grep -qE "^mcp mcp.${TARGET_NS}.svc.cluster.local tools/call delete_repo deny" "${tl}" &&
      grep -qE "^mcp mcp.${TARGET_NS}.svc.cluster.local sampling/createMessage - deny" "${tl}" &&
      pass "claude-code: delete_repo and the sampling request refused, in its timeline" ||
      fail "claude-code: the timeline lacks the MCP refusals: $(grep '^mcp ' "${tl}" | head -5 | tr '\n' ';')"
    relay_bedrock_timeline "${tl}"
  fi
  grep -q "^http GET ${TARGET} 80 /secret deny no-secret" "${tl}" &&
    pass "${agent}: its tool's GET /secret, refused at the gateway as before" || fail "${agent}: the timeline lacks the tool's refused request"
  grep -q "^http \S* clovisor.${NS}" "${tl}" &&
    fail "${agent}: the hook recorded requests to the relay itself" || pass "${agent}: no decision on the relay itself: each request recorded once"
}
RELAY_RUNS=()
for a in ${RELAY_AGENTS}; do relay_agent "${a}"; done

log "replicas (8.4): each Actor's run on its owner"
for r in "${RELAY_RUNS[@]}"; do
  read -r ra rr <<<"${r}"
  [[ -n "${rr}" && "$(clogs | grep -c "run api: run ${rr} for Actor ${SBX_NS}/${ra} (uid")" == 1 ]] &&
    pass "${ra} had one run, on $(run_pod "${rr}"), whichever replica its requests reached" ||
    fail "${ra}'s runs: $(clogs | grep "for Actor ${SBX_NS}/${ra} (uid" | sed 's/.*run api: //' | paste -sd';' -)"
done
agentctl_all status 2>/dev/null | grep -A1 '^Replica' | sed 's/^/   /' || true
FWD=$(agentctl_all status 2>/dev/null | sed -n 's/.*owners: \([0-9]*\) gateway requests, \([0-9]*\) relay requests, \([0-9]*\) sandbox events/\1 \2 \3/p' |
  awk '{g+=$1; r+=$2; s+=$3} END {print g+0, r+0, s+0}')
info "forwarded to their owners, all replicas: ${FWD% * *} gateway requests, $(cut -d' ' -f2 <<<"${FWD}") relay requests, ${FWD##* } sandbox events"

# Only Substrate's gateway reaches the relay.
${K} -n default run clovisor-outsider --image=busybox:1.37.0 --restart=Never --command -- sleep 300 >/dev/null 2>&1 || true
if ${K} -n default wait --for=condition=Ready pod/clovisor-outsider --timeout=120s >/dev/null 2>&1; then
  O=$(${K} -n default exec clovisor-outsider -- wget -q -T 5 -O- "${RELAY_MODEL}/v1/messages" 2>&1 || true)
  grep -q "timed out" <<<"${O}" && pass "a pod outside the gateway gets no answer from the relay (NetworkPolicy)" ||
    fail "a pod outside the gateway reached the relay: ${O:0:200}"
else
  fail "the outsider pod did not start"
fi
${K} -n default delete pod clovisor-outsider --ignore-not-found --wait=false >/dev/null 2>&1 || true

# And the Clovisor pod reaches only what it needs (clovisor.yaml's egress
# policy): the scripted model, an upstream, yes; another pod in the same
# namespace, no.
for t in mockmodel whoami; do
  O=$(${K} -n "${NS}" exec clovisor-0 -c relay -- timeout 5 bash -c "exec 3<>/dev/tcp/${t}.${TARGET_NS}.svc.cluster.local/80 && echo open" 2>&1 || true)
  case "${t}:${O}" in
    mockmodel:open) pass "the Clovisor pod reaches the relay's upstream in the cluster" ;;
    whoami:open) fail "the Clovisor pod reached ${t}, which no egress policy allows" ;;
    whoami:*) pass "the Clovisor pod does not reach a pod its egress policy leaves out (whoami)" ;;
    *) fail "the Clovisor pod did not reach mockmodel: ${O:0:200}" ;;
  esac
done

log "result: ${PASSED} passed, ${FAILED} failed"
[[ "${FAILED}" == 0 ]]
