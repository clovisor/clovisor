#!/bin/bash
# The 8.0 spike: what reaches a relay in the cluster that an Actor's base
# URL names, through Substrate's egress gateway and Clovisor's hook. Needs
# the cluster `make substrate-e2e` leaves (the agents' ActorTemplates in
# ate-demo-sandbox), and a Clovisor image whose hook sets x-clovisor-run
# (SPIKE_IMAGE; README.md). Puts Clovisor's image and policy back at the end.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CTX=${KUBECTL_CONTEXT:-kind-kind}
K="kubectl --context ${CTX}"
KATE="kubectl-ate --context ${CTX}"
NS=clovisor-system
SBX_NS=ate-demo-sandbox
SPIKE_IMAGE=${SPIKE_IMAGE:?the Clovisor image with the header patch}
RELAY=relay.${NS}.svc.cluster.local
MOCK=mockmodel.egress-target.svc.cluster.local
AGENTS=${AGENTS:-claude-code codex gemini-cli opencode}
PORT=18599
WORK=$(mktemp -d "${TMPDIR:-/tmp}/clovisor-p8.XXXXXX")
log() { printf '\n== %s\n' "$*"; }
res() { printf 'RESULT %s\n' "$*"; }

ORIG_IMAGE=$(${K} -n ${NS} get deploy clovisor -o jsonpath='{.spec.template.spec.containers[0].image}')
restore() {
  log "restore Clovisor (${ORIG_IMAGE}) and its policy"
  kill "${PF:-}" 2>/dev/null
  ${K} -n ${NS} create configmap clovisor-policy --from-file="${ROOT}/deploy/substrate/policy" --dry-run=client -o yaml | ${K} apply -f - >/dev/null
  ${K} -n ${NS} set env deploy/clovisor CLOVISOR_SPIKE_HEADER- >/dev/null
  ${K} -n ${NS} set image deploy/clovisor clovisor="${ORIG_IMAGE}" >/dev/null
  ${K} -n ${NS} rollout status deploy/clovisor --timeout=180s >/dev/null
  ${K} delete -f "${WORK}/relay.yaml" --ignore-not-found >/dev/null
  ${K} -n default delete pod p8-outsider --ignore-not-found >/dev/null
  for a in p8-probe $(printf "p8-%s " ${AGENTS}); do ${KATE} delete actor "$a" -a ${SBX_NS} >/dev/null 2>&1; done
}
trap restore EXIT

log "relay image and deployment"
RELAY_IMAGE=localhost:5001/clovisor-p8-relay:$(git -C "${ROOT}" rev-parse --short HEAD)
mkdir -p "${WORK}/img"
(cd "${ROOT}" && CGO_ENABLED=0 go build -o "${WORK}/img/relay" ./spikes/phase8/relay)
printf 'FROM scratch\nCOPY relay /relay\nUSER 65532\nENTRYPOINT ["/relay"]\n' >"${WORK}/img/Dockerfile"
docker buildx build -q --push -t "${RELAY_IMAGE}" "${WORK}/img" >/dev/null
sed "s|\${RELAY_IMAGE}|${RELAY_IMAGE}|" "${ROOT}/spikes/phase8/relay.yaml" >"${WORK}/relay.yaml"
${K} apply -f "${WORK}/relay.yaml" >/dev/null
${K} -n ${NS} rollout restart deploy/relay >/dev/null
${K} -n ${NS} rollout status deploy/relay --timeout=120s >/dev/null

log "Clovisor with the header patch, and a rule for the relay in the demo profiles"
cp -r "${ROOT}/deploy/substrate/policy" "${WORK}/policy"
for f in agents-demo egress-demo; do
  cat >>"${WORK}/policy/${f}.yaml" <<EOF
      - name: relay
        to: { fqdn: ["${RELAY}"], ports: [80, 443] }
        action: allow
EOF
done
${K} -n ${NS} create configmap clovisor-policy --from-file="${WORK}/policy" --dry-run=client -o yaml | ${K} apply -f - >/dev/null
${K} -n ${NS} set image deploy/clovisor clovisor="${SPIKE_IMAGE}" >/dev/null
${K} -n ${NS} set env deploy/clovisor CLOVISOR_SPIKE_HEADER=1 >/dev/null
${K} -n ${NS} rollout restart deploy/clovisor >/dev/null
${K} -n ${NS} rollout status deploy/clovisor --timeout=180s >/dev/null

# actor NAME TEMPLATE: a running Actor, with Substrate allowing everything,
# its process server at localhost:PORT.
actor() {
  kill "${PF:-}" 2>/dev/null; sleep 1
  # Actors left running kept the next from starting: the last one goes.
  [[ -n "${LAST:-}" ]] && ${KATE} delete actor "${LAST}" -a ${SBX_NS} >/dev/null 2>&1
  LAST=$1
  ${KATE} delete actor "$1" -a ${SBX_NS} >/dev/null 2>&1
  ${KATE} create actor "$1" -a ${SBX_NS} --template "$2" >/dev/null
  ${KATE} resume actor "$1" -a ${SBX_NS} >/dev/null 2>&1
  printf 'rules:\n- http: {hostnames: ["*"], ports: {all: {}}}\n- https: {hostnames: ["*"]}\n' |
    ${KATE} create egress-policy "$1" -a ${SBX_NS} -f - >/dev/null 2>&1
  for _ in $(seq 1 60); do
    ${KATE} get actors -a ${SBX_NS} 2>/dev/null | grep -E "^${SBX_NS} +$1 " | grep -q RUNNING && break
    sleep 3
  done
  ${KATE} proxy actor "$1" "${PORT}:80" -a ${SBX_NS} >"${WORK}/pf.log" 2>&1 &
  PF=$!
  for _ in $(seq 1 30); do sh_ 'true' && [[ "${EXIT}" == 0 ]] && return 0; sleep 1; done
  echo "actor $1 does not answer: $(cat "${WORK}/pf.log")"; return 1
}
# sh_ SCRIPT [ENV-JSON]: bash -c SCRIPT in the Actor.
sh_() {
  local out env=${2:-"{}"}
  out=$(python3 -c 'import json,sys; print(json.dumps({"command": ["bash", "-c", sys.argv[1]], "envvars": json.loads(sys.argv[2])}))' "$1" "${env}" |
    curl -s -m "${MAX:-60}" -X POST "http://localhost:${PORT}/process" -H 'Content-Type: application/json' -d @- || true)
  EXIT=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1] or "{}").get("exitCode", "none"))' "${out}" 2>/dev/null || echo none)
  OUT=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1] or "{}"); print(d.get("stdout", "")); print(d.get("stderr", "") + d.get("error", ""))' "${out}" 2>/dev/null || true)
}

# The gateway refuses (500) until it reaches the new Clovisor pod.
if [[ "${PROBE:-1}" == 1 ]]; then
log "from an Actor (claude-code's image: bash and curl)"
actor p8-probe claude-code || exit 1
for _ in $(seq 1 30); do sh_ "curl -s -o /dev/null -w '%{http_code}' http://${RELAY}/_relay/echo"; [[ "${OUT}" == 200* ]] && break; sleep 1; done

sh_ "head -c 100000 /dev/urandom > /tmp/b; sha256sum /tmp/b | cut -c1-16; curl -s -X POST -H 'x-clovisor-run: forged' -H 'x-clovisor-other: kept' --data-binary @/tmp/b http://${RELAY}/_relay/echo"
echo "${OUT}"
res "echo, 100 kB POST: $(tr '\n' ' ' <<<"${OUT}" | cut -c1-300)"

MAX=120 sh_ "head -c 8000000 /dev/zero > /tmp/big; curl -s -o /dev/null -w '%{http_code} %{size_upload}B up %{time_total}s' -X POST --data-binary @/tmp/big http://${RELAY}/_relay/echo"
res "8 MB POST: ${OUT}"

MAX=120 sh_ "curl -sN http://${RELAY}/_relay/sse?n=5\&gap=1000 | while IFS= read -r l; do [[ \$l == data:* ]] && echo \"\${EPOCHREALTIME} \$l\"; done"
echo "${OUT}"
res "SSE, 5 events 1s apart, arrival vs sent: $(grep -c data: <<<"${OUT}") events"

for s in ${HOLDS-10 70 130}; do
  MAX=$((s+30)) sh_ "curl -s -m $((s+20)) -o /dev/null -w '%{http_code} %{time_total}s' http://${RELAY}/_relay/hold?s=${s}"
  res "held ${s}s: ${OUT}"
done

sh_ "curl -sN -X POST -H 'content-type: application/json' -d '{\"model\":\"mock\",\"stream\":true,\"max_tokens\":64,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}' http://${RELAY}/${MOCK}/v1/messages | head -c 400"
res "forwarded to the mock, streamed: $(head -c 200 <<<"${OUT}" | tr '\n' ' ')"

sh_ "curl -s -o /dev/null -w '%{http_code}' https://${RELAY}/_relay/echo; echo; curl -s https://${RELAY}/_relay/echo | head -c 300"
res "https to the relay (its own certificate): $(tr '\n' ' ' <<<"${OUT}" | cut -c1-300)"

log "from a pod that is not the gateway"
${K} -n default run p8-outsider --image=busybox:1.37.0 --restart=Never --command -- sleep 300 >/dev/null
${K} -n default wait --for=condition=Ready pod/p8-outsider --timeout=90s >/dev/null
O=$(${K} -n default exec p8-outsider -- wget -q -T 5 -O- "http://${RELAY}/_relay/echo" 2>&1 | head -c 200)
res "outsider -> relay: ${O:-no answer}"
O=$(${K} -n default exec p8-outsider -- wget -q -T 5 -O- "http://${MOCK}/" 2>&1 | head -c 120)
res "outsider -> mock model (no policy), for comparison: ${O:-no answer}"
fi

log "the agents, with the relay as their model base URL"
for a in ${AGENTS}; do
  actor "p8-${a}" "${a}" || { res "${a}: no Actor"; continue; }
  from=$(${K} -n ${NS} logs deploy/relay 2>/dev/null | wc -l)
  MAX=200 sh_ "agent-turn ${a} 'MOCK-RUN: curl -s http://whoami.egress-target.svc.cluster.local/allowed'" "{\"MODEL_URL\": \"http://${RELAY}/${MOCK}\"}"
  ${K} -n ${NS} logs deploy/relay 2>/dev/null | tail -n +"$((from+1))" | grep -E ' in (tls )?[A-Z]+ ' >"${WORK}/relay-${a}.log"
  sed 's/^/   /' "${WORK}/relay-${a}.log" | cut -c1-220 | head -8
  calls=$(grep -c " /${MOCK}/" "${WORK}/relay-${a}.log")
  signed=$(grep " /${MOCK}/" "${WORK}/relay-${a}.log" | grep -c 'x-clovisor-run:')
  grep -q "mock: done" <<<"${OUT}" && done_="finished" || done_="did not finish: $(tail -3 <<<"${OUT}" | tr '\n' ' ' | cut -c1-200)"
  res "${a}: turn ${done_}; ${calls} model calls through the relay, ${signed} with the run header"
done
