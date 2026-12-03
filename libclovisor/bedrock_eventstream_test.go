// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

package clovisor

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/clovisor/clovisor/libclovisor/policy"
)

// eventFrameBytes encodes an AWS event-stream frame with string headers,
// as Bedrock sends them.
func eventFrameBytes(headers [][2]string, payload []byte) []byte {
	var h []byte
	for _, kv := range headers {
		h = append(h, byte(len(kv[0])))
		h = append(h, kv[0]...)
		h = append(h, 7)
		h = binary.BigEndian.AppendUint16(h, uint16(len(kv[1])))
		h = append(h, kv[1]...)
	}
	total := 12 + len(h) + len(payload) + 4
	b := binary.BigEndian.AppendUint32(nil, uint32(total))
	b = binary.BigEndian.AppendUint32(b, uint32(len(h)))
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	b = append(b, h...)
	b = append(b, payload...)
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}

// bedrockEvent is an event frame, its payload JSON.
func bedrockEvent(eventType, payload string) []byte {
	return eventFrameBytes([][2]string{{":event-type", eventType}, {":content-type", "application/json"}, {":message-type", "event"}}, []byte(payload))
}

// bedrockChunk is a streamed invoke's chunk: the model's own event, base64.
func bedrockChunk(inner string) []byte {
	return bedrockEvent("chunk", `{"bytes":"`+base64.StdEncoding.EncodeToString([]byte(inner))+`","p":"abc"}`)
}

func TestNextEventFrame(t *testing.T) {
	// Every header type, then the strings it reads.
	var h []byte
	add := func(name string, typ byte, v []byte) {
		h = append(h, byte(len(name)))
		h = append(h, name...)
		h = append(h, typ)
		h = append(h, v...)
	}
	add("t", 0, nil)
	add("f", 1, nil)
	add("b", 2, []byte{1})
	add("s", 3, []byte{0, 1})
	add("i", 4, []byte{0, 0, 0, 1})
	add("l", 5, make([]byte, 8))
	add("x", 6, []byte{0, 2, 'h', 'i'})
	add(":message-type", 7, []byte{0, 5, 'e', 'v', 'e', 'n', 't'})
	add("ts", 8, make([]byte, 8))
	add("u", 9, make([]byte, 16))
	add(":event-type", 7, []byte{0, 8, 'm', 'e', 't', 'a', 'd', 'a', 't', 'a'})
	total := 12 + len(h) + 2 + 4
	b := binary.BigEndian.AppendUint32(nil, uint32(total))
	b = binary.BigEndian.AppendUint32(b, uint32(len(h)))
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	b = append(append(b, h...), "{}"...)
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))

	f, n, err := nextEventFrame(append(b, 0xff))
	if err != nil || n != len(b) || f.messageType != "event" || f.eventType != "metadata" || string(f.payload) != "{}" {
		t.Fatalf("frame: %+v %d %v", f, n, err)
	}
	for i := range len(b) - 1 {
		if _, n, err := nextEventFrame(b[:i]); n != 0 || err != nil {
			t.Fatalf("incomplete at %d: %d %v", i, n, err)
		}
	}
	bad := append([]byte(nil), b...)
	bad[len(bad)-6] ^= 1 // the payload
	if _, _, err := nextEventFrame(bad); err == nil {
		t.Error("a bad message CRC read")
	}
	if _, _, err := nextEventFrame([]byte("data: {\"x\":1}\n\n")); err == nil {
		t.Error("SSE read as an event stream")
	}
}

func TestSigV4SignedHeaders(t *testing.T) {
	m := sigV4SignedHeaders("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261203/us-east-1/bedrock/aws4_request, SignedHeaders=Accept-Encoding;content-length;host;x-amz-date, Signature=abc")
	if !m["accept-encoding"] || !m["content-length"] || !m["host"] || m["content-type"] {
		t.Errorf("signed: %v", m)
	}
	if sigV4SignedHeaders("Bearer abc") != nil || sigV4SignedHeaders("") != nil {
		t.Error("not SigV4, read as it")
	}
	if m := sigV4SignedHeaders("AWS4-HMAC-SHA256 Credential=x"); m == nil || len(m) != 0 {
		t.Errorf("no SignedHeaders: %v", m)
	}
}

// bedrockCall is budgetCall with request and response headers of its own.
func bedrockCall(t *testing.T, xp *ExtProcServer, c testClient, path, body string, reqH, respH map[string]string, chunks ...[]byte) budgetExchange {
	t.Helper()
	attrs := map[string]interface{}{"source.address": c.src.String(), "destination.address": c.dst.String()}
	req, h := reqWith(attrs, "POST", "api.example.com", path, reqH)
	resp, st := xp.onHeaders(context.Background(), req, h)
	var ex budgetExchange
	if ex.code, ex.msg = status(resp); ex.code != 0 {
		return ex
	}
	ex.removed = resp.GetRequestHeaders().GetResponse().GetHeaderMutation().GetRemoveHeaders()
	if st == nil || st.budget == nil {
		t.Fatalf("not followed: %v", resp)
	}
	_, r := xp.onBody(st, []byte(body), true)
	if ex.code, ex.msg = status(r); ex.code != 0 {
		st.done(xp)
		return ex
	}
	ex.sent = r.GetRequestBody().GetResponse().GetBodyMutation().GetBody()
	rh := &extprocv3.HttpHeaders{Headers: &corev3.HeaderMap{}}
	for k, v := range respH {
		rh.Headers.Headers = append(rh.Headers.Headers, &corev3.HeaderValue{Key: k, RawValue: []byte(v)})
	}
	xp.onBudgetResponseHeaders(st.budget, rh)
	for i, ch := range chunks {
		r := xp.onBudgetResponseBody(st.budget, ch, i == len(chunks)-1)
		if m := r.GetResponseBody().GetResponse().GetBodyMutation(); m != nil {
			t.Fatalf("a Bedrock response changed: %q", m.GetBody())
		}
		ex.received = append(ex.received, ch...)
	}
	st.done(xp)
	return ex
}

func TestExtProcBudgetBedrock(t *testing.T) {
	xp, events, c, _ := budgetFixture(t, budgetXP)
	prices := `kind: ModelPrices
metadata: { name: test }
spec:
  models:
    - { match: "*anthropic.claude-sonnet-4-5*", input: 3, output: 15, cache_read: 0.3 }
    - { match: "meta.llama*", input: 1, output: 1 }
    - { match: "amazon.nova*", input: 1, output: 1 }
    - { match: "gpt-5", input: 1, output: 1 }
`
	mp, err := policy.ParsePrices([]byte(prices))
	if err != nil {
		t.Fatal(err)
	}
	xp.Budgets.Prices = func() *policy.ModelPrices { return mp }
	const sonnet = "/model/us.anthropic.claude-sonnet-4-5-20250929-v1%3A0"
	ok := map[string]string{":status": "200", "content-type": "application/json"}
	evs := map[string]string{":status": "200", "content-type": "application/vnd.amazon.eventstream"}
	withCounts := func(h map[string]string, in, out string) map[string]string {
		m := map[string]string{"x-amzn-bedrock-input-token-count": in, "x-amzn-bedrock-output-token-count": out}
		for k, v := range h {
			m[k] = v
		}
		return m
	}
	anthropicBody := `{"anthropic_version":"bedrock-2023-05-31","max_tokens":10,"messages":[]}`

	// Invoke, Anthropic's own response: its usage, cache apart, over
	// Bedrock's headers; charged as the Bedrock model, not the name the
	// response gives.
	bedrockCall(t, xp, c, sonnet+"/invoke", anthropicBody, nil, withCounts(ok, "1100", "50"),
		[]byte(`{"model":"claude-sonnet-4-5-20250929","content":[],"usage":{"input_tokens":100,"output_tokens":50,"cache_read_input_tokens":1000}}`))
	// Invoke, a model whose usage is not read: Bedrock's headers.
	bedrockCall(t, xp, c, "/model/meta.llama4-maverick-17b-instruct-v1%3A0/invoke", `{"prompt":"hi"}`, nil, withCounts(ok, "12", "3"),
		[]byte(`{"generation":"hello","prompt_token_count":12,"generation_token_count":3}`))
	// Converse: its camelCase usage.
	bedrockCall(t, xp, c, "/model/amazon.nova-pro-v1%3A0/converse", `{"messages":[]}`, nil, ok,
		[]byte(`{"output":{"message":{}},"stopReason":"end_turn","usage":{"inputTokens":20,"outputTokens":7,"cacheReadInputTokens":100,"totalTokens":127}}`))
	// A streamed invoke, frames split anywhere: the model's own events,
	// base64 in each chunk; Bedrock's metrics in the last.
	stream := append(append(append([]byte(nil),
		bedrockChunk(`{"type":"message_start","message":{"model":"claude-sonnet-4-5-20250929","usage":{"input_tokens":50,"output_tokens":1}}}`)...),
		bedrockChunk(`{"type":"message_delta","usage":{"output_tokens":9}}`)...),
		bedrockChunk(`{"type":"message_stop","amazon-bedrock-invocationMetrics":{"inputTokenCount":50,"outputTokenCount":9,"invocationLatency":1,"firstByteLatency":1}}`)...)
	ex := bedrockCall(t, xp, c, sonnet+"/invoke-with-response-stream", anthropicBody, nil, evs, stream[:7], stream[7:100], stream[100:])
	if string(ex.received) != string(stream) {
		t.Fatal("the stream was not passed on as sent")
	}
	// A streamed invoke whose model's usage is not read: the metrics.
	bedrockCall(t, xp, c, "/model/meta.llama4-maverick-17b-instruct-v1%3A0/invoke-with-response-stream", `{"prompt":"hi"}`, nil, evs,
		bedrockChunk(`{"generation":"he"}`),
		bedrockChunk(`{"generation":"llo","amazon-bedrock-invocationMetrics":{"inputTokenCount":40,"outputTokenCount":5}}`))
	// A streamed converse: its metadata event. An exception frame is not
	// read.
	bedrockCall(t, xp, c, "/model/amazon.nova-pro-v1%3A0/converse-stream", `{"messages":[]}`, nil, evs,
		bedrockEvent("messageStart", `{"role":"assistant"}`),
		bedrockEvent("contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"hi"}}`),
		eventFrameBytes([][2]string{{":message-type", "exception"}, {":exception-type", "x"}}, []byte(`{"usage":{"inputTokens":9999}}`)),
		bedrockEvent("metadata", `{"usage":{"inputTokens":11,"outputTokens":2,"totalTokens":13},"metrics":{"latencyMs":5}}`))
	// Not an event stream after all: estimated.
	bedrockCall(t, xp, c, "/model/amazon.nova-pro-v1%3A0/converse-stream", `{"messages":[]}`, nil, evs, []byte("not frames at all"))

	var got []string
	for _, e := range usageEvents(events) {
		got = append(got, strings.Join([]string{e.Model, itoa(e.Usage.Input), itoa(e.Usage.Output), itoa(e.Usage.CacheRead), boolS(e.Estimated), boolS(e.Streamed)}, ":"))
	}
	want := []string{
		"us.anthropic.claude-sonnet-4-5-20250929-v1:0:100:50:1000:false:false",
		"meta.llama4-maverick-17b-instruct-v1:0:12:3:0:false:false",
		"amazon.nova-pro-v1:0:20:7:100:false:false",
		"us.anthropic.claude-sonnet-4-5-20250929-v1:0:50:9:0:false:true",
		"meta.llama4-maverick-17b-instruct-v1:0:40:5:0:false:true",
		"amazon.nova-pro-v1:0:11:2:0:false:true",
		"amazon.nova-pro-v1:0:4:5:0:true:true",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("usage events\n got %v\nwant %v", got, want)
	}

	// Signed with SigV4: no header it signed is removed, and its body is
	// sent as it is, include_usage not set.
	sig := map[string]string{"accept-encoding": "gzip", "authorization": "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261203/us-east-1/bedrock/aws4_request, " +
		"SignedHeaders=accept-encoding;content-length;host;x-amz-date, Signature=abc"}
	ex = bedrockCall(t, xp, c, sonnet+"/invoke", anthropicBody, sig, ok, []byte(`{}`))
	if ex.code != 0 || len(ex.removed) != 0 || string(ex.sent) != anthropicBody {
		t.Errorf("SigV4 invoke: removed %v, sent %q", ex.removed, ex.sent)
	}
	ex = bedrockCall(t, xp, c, "/openai/v1/chat/completions", `{"model":"gpt-5","stream":true}`, sig, ok, []byte(`{}`))
	if ex.code != 0 || len(ex.removed) != 0 || string(ex.sent) != `{"model":"gpt-5","stream":true}` {
		t.Errorf("SigV4 completions: removed %v, sent %q", ex.removed, ex.sent)
	}
	// Signed without Accept-Encoding: that one is removed still.
	sig["authorization"] = strings.Replace(sig["authorization"], "accept-encoding;", "", 1)
	if ex = bedrockCall(t, xp, c, sonnet+"/invoke", anthropicBody, sig, ok, []byte(`{}`)); strings.Join(ex.removed, ",") != "accept-encoding" {
		t.Errorf("unsigned Accept-Encoding: removed %v", ex.removed)
	}
}
