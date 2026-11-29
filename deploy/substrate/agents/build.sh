#!/usr/bin/env bash
# Copyright (c) Authors of Clovisor
#
# All rights reserved. This program and the accompanying materials
# are made available under the terms of the Apache License, Version 2.0
# which accompanies this distribution, and is available at
# http://www.apache.org/licenses/LICENSE-2.0
#
# An Actor image with a coding agent (milestone 7.6): Substrate's sandbox
# demo image (Alpine, with its process server), with bash and curl, and
# the agent at the version integration/agents/package-lock.json pins,
# checked against the lockfile's integrity hash.
#
#   deploy/substrate/agents/build.sh AGENT BASE_IMAGE OUT_IMAGE
#
# AGENT is claude-code, codex, gemini-cli or opencode. BASE_IMAGE is the
# sandbox demo template's image. OUT_IMAGE is pushed, and removed from the
# local store; printed are its digest reference, the agent's version, the
# path of the program the agent runs as, and that file's SHA-256 ("-" for
# Gemini CLI, which runs as Alpine's node). Packages are cached in
# ~/.cache/clovisor/agents. Needs docker with buildx, curl, openssl and
# python3.
set -o errexit -o nounset -o pipefail
[[ $# -eq 3 ]] || { echo "usage: $0 AGENT BASE_IMAGE OUT_IMAGE" >&2; exit 2; }
AGENT=$1 BASE=$2 OUT=$3
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
LOCK=${ROOT}/integration/agents/package-lock.json
CACHE=${XDG_CACHE_HOME:-${HOME}/.cache}/clovisor/agents
WORK=$(mktemp -d "${TMPDIR:-/tmp}/clovisor-agent.XXXXXX")
trap 'rm -rf "${WORK}"' EXIT

case "$(docker version -f '{{.Server.Arch}}')" in
  arm64) NPMARCH=arm64 TRIPLE=aarch64-unknown-linux-musl ;;
  amd64) NPMARCH=x64 TRIPLE=x86_64-unknown-linux-musl ;;
  *) echo "no agent builds for $(docker version -f '{{.Server.Arch}}')" >&2; exit 1 ;;
esac
# Per agent: the npm package, what of it the image gets, and from Alpine.
APK="bash curl"
case "${AGENT}" in
  claude-code) PKG="@anthropic-ai/claude-code-linux-${NPMARCH}-musl" ;;
  codex) PKG="@openai/codex-linux-${NPMARCH}" ;;
  gemini-cli) PKG="@google/gemini-cli" APK="${APK} nodejs" ;;
  opencode) PKG="opencode-linux-${NPMARCH}-musl" APK="${APK} libstdc++ libgcc" ;;
  *) echo "unknown agent ${AGENT}: claude-code, codex, gemini-cli or opencode" >&2; exit 2 ;;
esac
read -r VERSION URL INTEGRITY < <(python3 -c '
import json, sys
p = json.load(open(sys.argv[1]))["packages"]["node_modules/" + sys.argv[2]]
print(p["version"].split("-")[0], p["resolved"], p["integrity"])' "${LOCK}" "${PKG}")
[[ "${INTEGRITY}" == sha512-* ]] || { echo "${PKG}: no sha512 integrity in ${LOCK}" >&2; exit 1; }

TGZ=${CACHE}/${URL##*/}
check() { [[ "sha512-$(openssl dgst -sha512 -binary "$1" | base64 -w0)" == "${INTEGRITY}" ]]; }
if [[ ! -f "${TGZ}" ]] || ! check "${TGZ}"; then
  mkdir -p "${CACHE}"
  curl -fsSL -o "${TGZ}.part" "${URL}"
  check "${TGZ}.part" || { rm -f "${TGZ}.part"; echo "${URL}: does not match the lockfile's integrity" >&2; exit 1; }
  mv "${TGZ}.part" "${TGZ}"
fi

mkdir -p "${WORK}/root/usr/local/bin"
L=${WORK}/root/usr/local
case "${AGENT}" in
  claude-code)
    tar -xzf "${TGZ}" -C "${WORK}" package/claude
    mv "${WORK}/package/claude" "${L}/bin/claude"
    BIN=/usr/local/bin/claude ;;
  codex)
    # Its binaries and its rg; not its voice helper.
    V=package/vendor/${TRIPLE}
    tar -xzf "${TGZ}" -C "${WORK}" "${V}/bin" "${V}/codex-path"
    mv "${WORK}/${V}/bin/"* "${WORK}/${V}/codex-path/rg" "${L}/bin/"
    BIN=/usr/local/bin/codex ;;
  gemini-cli)
    mkdir -p "${L}/lib/gemini-cli"
    tar -xzf "${TGZ}" -C "${L}/lib/gemini-cli" --strip-components=1
    printf '#!/bin/sh\nexec node /usr/local/lib/gemini-cli/bundle/gemini.js "$@"\n' >"${L}/bin/gemini"
    BIN=/usr/bin/node ;;
  opencode)
    tar -xzf "${TGZ}" -C "${WORK}" package/bin/opencode
    mv "${WORK}/package/bin/opencode" "${L}/bin/opencode"
    BIN=/usr/local/bin/opencode ;;
esac
# One turn, as the e2e sends it.
cp "$(dirname "$0")/turn.sh" "${L}/bin/agent-turn"
chmod -R a+rX "${WORK}/root"
chmod 0755 "${L}/bin/"*
SHA=-
[[ "${BIN}" == /usr/local/* ]] && SHA=$(sha256sum "${WORK}/root${BIN}" | cut -c1-64)

cat >"${WORK}/Dockerfile" <<DOCKERFILE
FROM ${BASE}
LABEL dev.clovisor.agent="${AGENT} ${VERSION}" dev.clovisor.agent-base="${BASE}"
# The agents' shell tools need bash; the test's tool call uses curl.
RUN apk add --no-cache ${APK}
COPY root/ /
ENV SHELL=/bin/bash
DOCKERFILE
# buildx, as Substrate's installer builds: with any builder, it pushes.
docker buildx build -q --push --metadata-file "${WORK}/meta.json" -t "${OUT}" "${WORK}" >/dev/null
DIGEST=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "${WORK}/meta.json")
[[ "${DIGEST}" == sha256:* ]] || { echo "no digest for ${OUT} after the push" >&2; exit 1; }
# The registry has it; the local copy is only disk.
docker image rm "${OUT}" >/dev/null 2>&1 || true
echo "${OUT%:*}@${DIGEST} ${VERSION} ${BIN} ${SHA}"
