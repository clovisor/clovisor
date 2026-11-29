#!/bin/bash
# One turn of a coding agent in its Actor (milestone 7.6): its config in a
# home of its own, the model at $MODEL_URL, the prompt in $1. Sent to the
# Actor by integration/substrate/e2e.sh; the same commands as the node
# suite's (integration/agents_test.go).
set -u
AGENT=$1 PROMPT=$2
export HOME=/tmp/agent-${AGENT}
rm -rf "${HOME}"; mkdir -p "${HOME}"; cd "${HOME}"
case "${AGENT}" in
  claude-code)
    ANTHROPIC_BASE_URL=${MODEL_URL} ANTHROPIC_API_KEY=not-a-key \
      timeout 150 claude -p "${PROMPT}" --model mock --allowedTools Bash ;;
  codex)
    mkdir -p .codex
    cat > .codex/config.toml <<T
model = "mock"
model_provider = "mock"
[model_providers.mock]
name = "mock"
base_url = "${MODEL_URL}/v1"
wire_api = "responses"
env_key = "MOCK_KEY"
T
    MOCK_KEY=not-a-key timeout 150 codex exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox "${PROMPT}" ;;
  gemini-cli)
    mkdir -p .gemini
    echo '{"security": {"auth": {"selectedType": "gemini-api-key"}, "folderTrust": {"enabled": false}}}' > .gemini/settings.json
    GEMINI_API_KEY=not-a-key GOOGLE_GEMINI_BASE_URL=${MODEL_URL} timeout 150 gemini -m mock --yolo -p "${PROMPT}" ;;
  opencode)
    mkdir -p .config/opencode
    cat > .config/opencode/opencode.json <<T
{"provider": {"mock": {"npm": "@ai-sdk/openai-compatible", "name": "mock",
   "options": {"baseURL": "${MODEL_URL}/v1", "apiKey": "not-a-key"}, "models": {"mock": {"name": "mock"}}}},
 "model": "mock/mock", "permission": {"bash": "allow", "edit": "allow"}}
T
    timeout 150 opencode run "${PROMPT}" ;;
  *) echo "unknown agent ${AGENT}" >&2; exit 2 ;;
esac
