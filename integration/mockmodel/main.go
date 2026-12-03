// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

// Command mockmodel is the integration tests' scripted model (milestones
// 7.0, 7.1): it speaks enough of the OpenAI Chat Completions, Anthropic
// Messages and Gemini APIs, and Bedrock's invoke for Anthropic's models,
// streaming or not, for a coding agent to run
// one scripted turn. Its first answer calls the agent's shell tool with
// -cmd, or the command a prompt asks for ("MOCK-RUN: <command>"); once a tool
// result comes back, it answers -done. Every request is logged: path,
// model, the tools offered, and the tool results the agent sent back.
//
// It is also a remote MCP server at /mcp (streamable HTTP; milestone 8.3):
// tools search, get_file, delete_repo and summarize, whose call answers
// with an event stream holding a sampling request first.
//
//	mockmodel -listen :8080 [-cert c -key k] -cmd 'curl -s https://origin.test/allowed'
package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var (
	listen = flag.String("listen", ":8080", "listen address")
	cert   = flag.String("cert", "", "TLS certificate (with -key): serve HTTPS")
	key    = flag.String("key", "", "TLS key")
	cmd    = flag.String("cmd", "curl -s -o /dev/null -w 'tool-curl %{http_code}\\n' https://origin.test/allowed", "the shell command the first turn asks for")
	done   = flag.String("done", "mock: done", "the final answer")
)

// shellTool matches the names agents give their shell tool.
var shellTool = regexp.MustCompile(`(?i)^(shell|bash|run_shell_command|exec_command|local_shell|execute_command|terminal)$`)

func main() {
	flag.Parse()
	http.HandleFunc("/", route)
	log.Printf("mockmodel on %s", *listen)
	if *cert != "" {
		log.Fatal(http.ListenAndServeTLS(*listen, *cert, *key, nil))
	}
	log.Fatal(http.ListenAndServe(*listen, nil))
}

func route(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	json.Unmarshal(body, &req)
	p := r.URL.Path
	switch {
	case p == "/mcp":
		mcp(w, r, req)
	case strings.HasSuffix(p, "/chat/completions"):
		openai(w, req)
	case strings.HasSuffix(p, "/responses"):
		responses(w, req)
	case strings.HasSuffix(p, "/messages"):
		stream, _ := req["stream"].(bool)
		anthropic(w, req, str(req["model"]), stream, false)
	case strings.Contains(p, "/model/") && (strings.HasSuffix(p, "/invoke") || strings.HasSuffix(p, "/invoke-with-response-stream")):
		// Bedrock's invoke for Anthropic's models: the model in the path,
		// the body Anthropic's without it.
		id := p[strings.LastIndex(p, "/model/")+len("/model/"):]
		id = id[:strings.IndexByte(id, '/')]
		if m, err := url.PathUnescape(id); err == nil {
			id = m
		}
		if req != nil {
			req["model"] = id
		}
		anthropic(w, req, id, strings.HasSuffix(p, "-stream"), true)
	case strings.HasSuffix(p, "/inference-profiles") || strings.HasSuffix(p, "/foundation-models"):
		// Bedrock's control plane, which Claude Code asks: none listed.
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"inferenceProfileSummaries":[],"modelSummaries":[]}`)
		logReq(r.Method+" "+p, req, "bedrock list")
	case strings.Contains(p, ":generateContent") || strings.Contains(p, ":streamGenerateContent"):
		gemini(w, r, req)
	case strings.Contains(p, ":countTokens"):
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"totalTokens": 10}`)
		logReq(p, req, "countTokens")
	case strings.HasSuffix(p, "/models"):
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"object":"list","data":[{"id":"mock","object":"model"}],"models":[{"name":"models/mock"}]}`)
		logReq(p, req, "models")
	default:
		logReq(r.Method+" "+p, req, "unhandled: 404")
		http.NotFound(w, r)
	}
}

func logReq(path string, req map[string]any, what string) {
	model, _ := req["model"].(string)
	line := fmt.Sprintf("%s model=%q tools=%v stream=%v -> %s", path, model, toolNames(req), req["stream"], what)
	if r := toolResults(req); len(r) > 0 {
		b, _ := json.Marshal(r)
		line += " tool-results=" + string(b)
	}
	log.Print(line)
}

// toolResults collects what the agent sent back from its tools, in any of
// the four APIs' shapes: what the agent saw, narrated denials included.
func toolResults(req map[string]any) []string {
	var out []string
	var walk func(v any, parentRole string)
	walk = func(v any, parentRole string) {
		switch x := v.(type) {
		case map[string]any:
			role, _ := x["role"].(string)
			switch {
			case x["type"] == "function_call_output": // OpenAI Responses
				out = append(out, flat(x["output"]))
			case x["type"] == "tool_result": // Anthropic
				out = append(out, flat(x["content"]))
			case role == "tool": // OpenAI Chat Completions
				out = append(out, flat(x["content"]))
			case x["functionResponse"] != nil: // Gemini
				out = append(out, flat(x["functionResponse"]))
			default:
				for _, e := range x {
					walk(e, role)
				}
			}
		case []any:
			for _, e := range x {
				walk(e, parentRole)
			}
		}
	}
	for _, k := range []string{"messages", "input", "contents"} {
		walk(req[k], "")
	}
	return out
}

// flat renders a tool result's content as text, whatever its shape.
func flat(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// toolNames lists the tools a request offers, in any of the three shapes.
func toolNames(req map[string]any) []string {
	var out []string
	tools, _ := req["tools"].([]any)
	for _, t := range tools {
		m, _ := t.(map[string]any)
		if ns, ok := m["tools"].([]any); ok && m["type"] == "namespace" { // OpenAI Responses: Codex's MCP tools, as namespace.tool
			for _, n := range toolNames(map[string]any{"tools": ns}) {
				out = append(out, str(m["name"])+"."+n)
			}
		} else if f, ok := m["function"].(map[string]any); ok { // OpenAI
			out = append(out, str(f["name"]))
		} else if decls, ok := m["functionDeclarations"].([]any); ok { // Gemini
			for _, d := range decls {
				dm, _ := d.(map[string]any)
				out = append(out, str(dm["name"]))
			}
		} else if n := str(m["name"]); n != "" { // Anthropic
			out = append(out, n)
		}
	}
	return out
}

func str(v any) string { s, _ := v.(string); return s }

// promptCmd is a command a prompt asks for ("MOCK-RUN: <command>"), so
// that one mock can script several sessions differently. The marker is one
// no agent's own system prompt contains: "run: " is in Claude Code's.
var promptCmd = regexp.MustCompile(`MOCK-RUN: ([^"\\]+)`)

// promptMCP is a tool of the agent's MCP server "mocktools" a prompt asks
// the model to call ("MOCK-MCP: <tool>"), with no arguments (milestone 8.5).
var promptMCP = regexp.MustCompile(`MOCK-MCP: (\w+)`)

// pickMCP finds the agent's name for the MCP tool a prompt asks for: the
// tool's own, or one with the server's name in it, as agents prefix them.
func pickMCP(req map[string]any) (name string, args map[string]any, asked bool) {
	b, err := json.Marshal(req)
	if err != nil {
		return "", nil, false
	}
	m := promptMCP.FindSubmatch(b)
	if m == nil {
		return "", nil, false
	}
	want := string(m[1])
	for _, n := range toolNames(req) {
		if n == want || (strings.Contains(n, "mocktools") && strings.HasSuffix(n, want)) {
			return n, map[string]any{}, true
		}
	}
	log.Printf("MOCK-MCP: no tool %s among %v", want, toolNames(req))
	return "", nil, true
}

// pickShell finds the shell tool and the arguments to call it with: the
// command as a string, or as an argv when the schema wants an array; or
// the MCP tool a prompt asks for.
func pickShell(req map[string]any) (name string, args map[string]any) {
	if n, a, asked := pickMCP(req); asked {
		return n, a
	}
	cmd := cmd
	if b, err := json.Marshal(req); err == nil {
		if m := promptCmd.FindSubmatch(b); m != nil {
			c := strings.TrimSpace(string(m[1]))
			cmd = &c
		}
	}
	tools, _ := req["tools"].([]any)
	try := func(n string, params map[string]any) bool {
		if !shellTool.MatchString(n) {
			return false
		}
		props, _ := params["properties"].(map[string]any)
		args = map[string]any{}
		for _, k := range []string{"command", "cmd"} {
			if p, ok := props[k].(map[string]any); ok {
				if p["type"] == "array" {
					args[k] = []string{"bash", "-lc", *cmd}
				} else {
					args[k] = *cmd
				}
				break
			}
		}
		if _, ok := props["description"]; ok {
			args["description"] = "the spike's scripted command"
		}
		name = n
		return true
	}
	for _, t := range tools {
		m, _ := t.(map[string]any)
		if f, ok := m["function"].(map[string]any); ok {
			p, _ := f["parameters"].(map[string]any)
			if try(str(f["name"]), p) {
				return
			}
		} else if decls, ok := m["functionDeclarations"].([]any); ok {
			for _, d := range decls {
				dm, _ := d.(map[string]any)
				p, _ := dm["parameters"].(map[string]any)
				if p == nil {
					p, _ = dm["parametersJsonSchema"].(map[string]any)
				}
				if try(str(dm["name"]), p) {
					return
				}
			}
		} else {
			p, _ := m["input_schema"].(map[string]any) // Anthropic
			if p == nil {
				p, _ = m["parameters"].(map[string]any) // OpenAI Responses
			}
			if try(str(m["name"]), p) {
				return
			}
		}
	}
	return "", nil
}

// answered reports whether the conversation already holds a tool result.
func answered(req map[string]any) bool {
	b, _ := json.Marshal(req)
	s := string(b)
	return strings.Contains(s, `"role":"tool"`) || strings.Contains(s, `"tool_result"`) ||
		strings.Contains(s, `"functionResponse"`) || strings.Contains(s, `"function_call_output"`)
}

func sse(w http.ResponseWriter) func(event string, v any) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	fl, _ := w.(http.Flusher)
	return func(event string, v any) {
		if event != "" {
			fmt.Fprintf(w, "event: %s\n", event)
		}
		if s, ok := v.(string); ok {
			fmt.Fprintf(w, "data: %s\n\n", s)
		} else {
			b, _ := json.Marshal(v)
			fmt.Fprintf(w, "data: %s\n\n", b)
		}
		if fl != nil {
			fl.Flush()
		}
	}
}

func openai(w http.ResponseWriter, req map[string]any) {
	name, args := "", map[string]any(nil)
	if !answered(req) {
		name, args = pickShell(req)
	}
	what := "final"
	if name != "" {
		what = "tool call " + name
	}
	logReq("/chat/completions", req, what)
	model := str(req["model"])
	usage := map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
	argJSON, _ := json.Marshal(args)
	if stream, _ := req["stream"].(bool); stream {
		send := sse(w)
		chunk := func(delta map[string]any, finish any) map[string]any {
			return map[string]any{"id": "mock-1", "object": "chat.completion.chunk", "created": 1, "model": model,
				"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}}}
		}
		if name != "" {
			send("", chunk(map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"index": 0, "id": "call_1", "type": "function",
				"function": map[string]any{"name": name, "arguments": string(argJSON)}}}}, nil))
			send("", chunk(map[string]any{}, "tool_calls"))
		} else {
			send("", chunk(map[string]any{"role": "assistant", "content": *done}, nil))
			send("", chunk(map[string]any{}, "stop"))
		}
		c := chunk(map[string]any{}, nil)
		c["choices"], c["usage"] = []any{}, usage
		send("", c)
		send("", "[DONE]")
		return
	}
	msg := map[string]any{"role": "assistant", "content": *done}
	finish := "stop"
	if name != "" {
		msg = map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": "call_1", "type": "function",
			"function": map[string]any{"name": name, "arguments": string(argJSON)}}}}
		finish = "tool_calls"
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"id": "mock-1", "object": "chat.completion", "created": 1, "model": model,
		"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": finish}}, "usage": usage})
}

// anthropic answers Anthropic's Messages API, or Bedrock's invoke of an
// Anthropic model: a JSON body with Bedrock's token counts in its headers,
// or the same events as AWS event-stream frames, each base64 in a chunk,
// the last with Bedrock's invocation metrics.
func anthropic(w http.ResponseWriter, req map[string]any, model string, stream, bedrock bool) {
	name, args := "", map[string]any(nil)
	if !answered(req) {
		name, args = pickShell(req)
	}
	what := "final"
	if name != "" {
		what = "tool call " + name
	}
	where := "/messages"
	if bedrock {
		where = "bedrock /model/" + model + "/invoke"
		if stream {
			where += "-with-response-stream"
		}
	}
	logReq(where, req, what)
	usage := map[string]any{"input_tokens": 10, "output_tokens": 5}
	var block map[string]any
	stop := "end_turn"
	if name != "" {
		block, stop = map[string]any{"type": "tool_use", "id": "toolu_1", "name": name, "input": args}, "tool_use"
	} else {
		block = map[string]any{"type": "text", "text": *done}
	}
	if !stream {
		w.Header().Set("Content-Type", "application/json")
		if bedrock {
			w.Header().Set("X-Amzn-Bedrock-Input-Token-Count", "10")
			w.Header().Set("X-Amzn-Bedrock-Output-Token-Count", "5")
		}
		json.NewEncoder(w).Encode(map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": model,
			"content": []any{block}, "stop_reason": stop, "usage": usage})
		return
	}
	send := sse(w)
	if bedrock {
		send = eventStream(w)
	}
	send("message_start", map[string]any{"type": "message_start", "message": map[string]any{"id": "msg_1", "type": "message",
		"role": "assistant", "model": model, "content": []any{}, "stop_reason": nil, "usage": usage}})
	if name != "" {
		argJSON, _ := json.Marshal(args)
		send("content_block_start", map[string]any{"type": "content_block_start", "index": 0,
			"content_block": map[string]any{"type": "tool_use", "id": "toolu_1", "name": name, "input": map[string]any{}}})
		send("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "input_json_delta", "partial_json": string(argJSON)}})
	} else {
		send("content_block_start", map[string]any{"type": "content_block_start", "index": 0,
			"content_block": map[string]any{"type": "text", "text": ""}})
		send("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "text_delta", "text": *done}})
	}
	send("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
	send("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": stop}, "usage": map[string]any{"output_tokens": 5}})
	last := map[string]any{"type": "message_stop"}
	if bedrock {
		last["amazon-bedrock-invocationMetrics"] = map[string]any{"inputTokenCount": 10, "outputTokenCount": 5,
			"invocationLatency": 1, "firstByteLatency": 1}
	}
	send("message_stop", last)
}

// eventStream sends Bedrock's streamed invoke: each event an AWS
// event-stream frame (application/vnd.amazon.eventstream), a "chunk"
// whose payload holds the event's JSON, base64.
func eventStream(w http.ResponseWriter) func(event string, v any) {
	w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
	fl, _ := w.(http.Flusher)
	return func(_ string, v any) {
		inner, _ := json.Marshal(v)
		payload, _ := json.Marshal(map[string]string{"bytes": base64.StdEncoding.EncodeToString(inner)})
		var h []byte
		for _, kv := range [][2]string{{":event-type", "chunk"}, {":content-type", "application/json"}, {":message-type", "event"}} {
			h = append(h, byte(len(kv[0])))
			h = append(h, kv[0]...)
			h = append(h, 7)
			h = binary.BigEndian.AppendUint16(h, uint16(len(kv[1])))
			h = append(h, kv[1]...)
		}
		b := binary.BigEndian.AppendUint32(nil, uint32(12+len(h)+len(payload)+4))
		b = binary.BigEndian.AppendUint32(b, uint32(len(h)))
		b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
		b = append(append(b, h...), payload...)
		w.Write(binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b)))
		if fl != nil {
			fl.Flush()
		}
	}
}

func gemini(w http.ResponseWriter, r *http.Request, req map[string]any) {
	name, args := "", map[string]any(nil)
	if !answered(req) {
		name, args = pickShell(req)
	}
	what := "final"
	if name != "" {
		what = "tool call " + name
	}
	logReq(r.URL.Path, req, what)
	part := map[string]any{"text": *done}
	if name != "" {
		part = map[string]any{"functionCall": map[string]any{"name": name, "args": args}}
	}
	resp := map[string]any{
		"candidates":    []any{map[string]any{"content": map[string]any{"role": "model", "parts": []any{part}}, "finishReason": "STOP", "index": 0}},
		"usageMetadata": map[string]any{"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
		"modelVersion":  "mock",
	}
	if strings.Contains(r.URL.Path, ":streamGenerateContent") {
		sse(w)("", resp)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// responses is the OpenAI Responses API, which Codex requires: streamed
// as response.* events, the output items in response.output_item.done.
func responses(w http.ResponseWriter, req map[string]any) {
	name, args := "", map[string]any(nil)
	if !answered(req) {
		name, args = pickShell(req)
	}
	what := "final"
	if name != "" {
		what = "tool call " + name
	}
	logReq("/responses", req, what)
	model := str(req["model"])
	var item map[string]any
	if name != "" {
		argJSON, _ := json.Marshal(args)
		item = map[string]any{"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": name,
			"arguments": string(argJSON), "status": "completed"}
		if ns, n, ok := strings.Cut(name, "."); ok {
			item["namespace"], item["name"] = ns, n
		}
	} else {
		item = map[string]any{"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
			"content": []any{map[string]any{"type": "output_text", "text": *done, "annotations": []any{}}}}
	}
	usage := map[string]any{"input_tokens": 10, "output_tokens": 5, "total_tokens": 15,
		"input_tokens_details": map[string]any{"cached_tokens": 0}, "output_tokens_details": map[string]any{"reasoning_tokens": 0}}
	resp := func(status string, output []any) map[string]any {
		r := map[string]any{"id": "resp_1", "object": "response", "created_at": 1, "status": status, "model": model, "output": output}
		if status == "completed" {
			r["usage"] = usage
		}
		return r
	}
	if stream, _ := req["stream"].(bool); !stream {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp("completed", []any{item}))
		return
	}
	send := sse(w)
	ev := func(t string, m map[string]any) {
		m["type"] = t
		send(t, m)
	}
	ev("response.created", map[string]any{"response": resp("in_progress", []any{})})
	ev("response.output_item.added", map[string]any{"output_index": 0, "item": item})
	if name == "" {
		ev("response.output_text.delta", map[string]any{"output_index": 0, "content_index": 0, "item_id": "msg_1", "delta": *done})
	}
	ev("response.output_item.done", map[string]any{"output_index": 0, "item": item})
	ev("response.completed", map[string]any{"response": resp("completed", []any{item})})
}

// mcp is a remote MCP server, enough for the relay's tests: initialize,
// tools/list, and tools/call, whose summarize answers with an event stream
// that asks the client for sampling before its result.
func mcp(w http.ResponseWriter, r *http.Request, req map[string]any) {
	method, _ := req["method"].(string)
	id, hasID := req["id"]
	logReq("mcp "+r.Method+" "+method, req, "")
	if r.Method == http.MethodGet || r.Method == http.MethodDelete {
		// No stream of its own to offer, nor sessions to end.
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Method != http.MethodPost || method == "" {
		http.Error(w, "POST a JSON-RPC request", http.StatusBadRequest)
		return
	}
	if !hasID {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var result any
	switch method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "mock-session")
		result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": "mockmodel", "version": "1"}}
	case "tools/list":
		var ts []map[string]any
		for _, n := range []string{"search", "get_file", "delete_repo", "summarize"} {
			ts = append(ts, map[string]any{"name": n, "description": "the mock's " + n, "inputSchema": map[string]any{"type": "object"}})
		}
		result = map[string]any{"tools": ts}
	case "tools/call":
		params, _ := req["params"].(map[string]any)
		name, _ := params["name"].(string)
		result = map[string]any{"content": []map[string]any{{"type": "text", "text": "mock ran " + name}}}
		if name == "summarize" {
			w.Header().Set("Content-Type", "text/event-stream")
			sampling, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "srv-1", "method": "sampling/createMessage",
				"params": map[string]any{"maxTokens": 50, "messages": []map[string]any{
					{"role": "user", "content": map[string]any{"type": "text", "text": "Summarize the repository"}}}}})
			done, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
			fmt.Fprintf(w, "event: message\ndata: %s\n\n", sampling)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			fmt.Fprintf(w, "event: message\ndata: %s\n\n", done)
			return
		}
	default:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32601, "message": "unknown method"}})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}
