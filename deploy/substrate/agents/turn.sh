#!/bin/bash
# One turn of a coding agent in its Actor (milestone 7.6): its config in a
# home of its own, the model at $MODEL_URL, the prompt in $1. Sent to the
# Actor by integration/substrate/e2e.sh; the same commands as the node
# suite's (integration/agents_test.go).
#
# AGENT_MODEL names the model it asks for (mock). MCP_URL, if set, is a
# remote MCP server the agent's own client connects to, as "mocktools"
# (milestone 8.5: through the relay). AGENT_API=bedrock: Claude Code
# calls Bedrock's API at $MODEL_URL instead (its model a Bedrock model ID,
# us.anthropic.mock-v1:0 by default), with no AWS credentials to sign.
set -u
AGENT=$1 PROMPT=$2
API=${AGENT_API:-}
MODEL=${AGENT_MODEL:-mock}
[[ "${API}" == bedrock ]] && MODEL=${AGENT_MODEL:-us.anthropic.mock-v1:0}
MCP=${MCP_URL:-}
export HOME=/tmp/agent-${AGENT}
rm -rf "${HOME}"; mkdir -p "${HOME}"; cd "${HOME}"
case "${AGENT}" in
  claude-code)
    mcp=()
    [[ -n "${MCP}" ]] && mcp=(--mcp-config "{\"mcpServers\": {\"mocktools\": {\"type\": \"http\", \"url\": \"${MCP}\"}}}")
    # MCP tools offered with the rest, not behind its tool search.
    api=(ANTHROPIC_BASE_URL="${MODEL_URL}" ANTHROPIC_API_KEY=not-a-key)
    # On Bedrock it retries a 403 as expired AWS credentials, 10 times by
    # default with backoff, past the turn's timeout: 2 here. The refusal's
    # narration is in its output once it gives up.
    [[ "${API}" == bedrock ]] && api=(CLAUDE_CODE_USE_BEDROCK=1 ANTHROPIC_BEDROCK_BASE_URL="${MODEL_URL}"
      CLAUDE_CODE_SKIP_BEDROCK_AUTH=1 AWS_REGION=us-east-1 CLAUDE_CODE_MAX_RETRIES=2)
    env "${api[@]}" ENABLE_TOOL_SEARCH=false \
      timeout 150 claude -p "${PROMPT}" --model "${MODEL}" --allowedTools Bash,mcp__mocktools "${mcp[@]}" ;;
  codex)
    mkdir -p .codex
    cat > .codex/config.toml <<T
model = "${MODEL}"
model_provider = "mock"
[model_providers.mock]
name = "mock"
base_url = "${MODEL_URL}/v1"
wire_api = "responses"
env_key = "MOCK_KEY"
T
    [[ -n "${MCP}" ]] && printf '[mcp_servers.mocktools]\nurl = "%s"\n' "${MCP}" >> .codex/config.toml
    MOCK_KEY=not-a-key timeout 150 codex exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox "${PROMPT}" ;;
  gemini-cli)
    mkdir -p .gemini
    mcp=
    [[ -n "${MCP}" ]] && mcp=", \"mcpServers\": {\"mocktools\": {\"httpUrl\": \"${MCP}\", \"trust\": true}}"
    echo "{\"security\": {\"auth\": {\"selectedType\": \"gemini-api-key\"}, \"folderTrust\": {\"enabled\": false}}${mcp}}" > .gemini/settings.json
    GEMINI_API_KEY=not-a-key GOOGLE_GEMINI_BASE_URL=${MODEL_URL} timeout 150 gemini -m "${MODEL}" --yolo -p "${PROMPT}" ;;
  opencode)
    mkdir -p .config/opencode
    mcp=
    [[ -n "${MCP}" ]] && mcp=", \"mcp\": {\"mocktools\": {\"type\": \"remote\", \"url\": \"${MCP}\", \"enabled\": true}}"
    cat > .config/opencode/opencode.json <<T
{"provider": {"mock": {"npm": "@ai-sdk/openai-compatible", "name": "mock",
   "options": {"baseURL": "${MODEL_URL}/v1", "apiKey": "not-a-key"}, "models": {"${MODEL}": {"name": "${MODEL}"}}}},
 "model": "mock/${MODEL}", "permission": {"bash": "allow", "edit": "allow"}${mcp}}
T
    timeout 150 opencode run "${PROMPT}" ;;
  *) echo "unknown agent ${AGENT}" >&2; exit 2 ;;
esac
