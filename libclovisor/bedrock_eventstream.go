// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

package clovisor

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"

	"github.com/clovisor/clovisor/libclovisor/policy"
)

// Bedrock's usage, for budgets. Bedrock streams its responses
// (invoke-with-response-stream, converse-stream) as AWS event streams,
// application/vnd.amazon.eventstream: binary frames, each
//
//	total length (4) | headers length (4) | prelude CRC (4) |
//	headers | payload | message CRC (4)
//
// big-endian, the CRCs CRC-32 (IEEE). A frame's headers say what it is
// (":message-type" event or exception, ":event-type"); an event's payload
// is JSON. A streamed invoke wraps each of the model's own chunks,
// base64, in {"bytes": ...}, its last carrying Bedrock's
// amazon-bedrock-invocationMetrics; a streamed converse sends its usage
// in a metadata event, as the Converse API's camelCase usage.

// eventFrameMax bounds one frame: Bedrock's are a chunk each.
const eventFrameMax = 16 << 20

// bedrockMetricsKey names Bedrock's counts in a streamed invoke's last
// chunk.
const bedrockMetricsKey = "amazon-bedrock-invocationMetrics"

type bedrockMetrics struct {
	Input      *int64 `json:"inputTokenCount"`
	Output     *int64 `json:"outputTokenCount"`
	CacheRead  *int64 `json:"cacheReadInputTokenCount"`
	CacheWrite *int64 `json:"cacheWriteInputTokenCount"`
}

// eventFrame is one event-stream frame's string headers and payload.
type eventFrame struct {
	messageType string
	eventType   string
	payload     []byte
}

var errEventStream = errors.New("not an AWS event stream")

// nextEventFrame reads the first frame in buf: n is its length, 0 while it
// is incomplete. An error means buf is not an event stream.
func nextEventFrame(buf []byte) (f eventFrame, n int, err error) {
	if len(buf) < 12 {
		return f, 0, nil
	}
	total := binary.BigEndian.Uint32(buf[0:4])
	hlen := binary.BigEndian.Uint32(buf[4:8])
	if crc32.ChecksumIEEE(buf[0:8]) != binary.BigEndian.Uint32(buf[8:12]) ||
		total < 16 || total > eventFrameMax || hlen > total-16 {
		return f, 0, errEventStream
	}
	if len(buf) < int(total) {
		return f, 0, nil
	}
	msg := buf[:total]
	if crc32.ChecksumIEEE(msg[:total-4]) != binary.BigEndian.Uint32(msg[total-4:]) {
		return f, 0, errEventStream
	}
	h := msg[12 : 12+hlen]
	for len(h) > 0 {
		nl := int(h[0])
		if len(h) < 1+nl+1 {
			return f, 0, errEventStream
		}
		name := string(h[1 : 1+nl])
		typ := h[1+nl]
		h = h[2+nl:]
		var size int
		switch typ {
		case 0, 1: // true, false
		case 2:
			size = 1
		case 3:
			size = 2
		case 4:
			size = 4
		case 5, 8: // int64, timestamp
			size = 8
		case 9: // uuid
			size = 16
		case 6, 7: // bytes, string: a 2-byte length first
			if len(h) < 2 {
				return f, 0, errEventStream
			}
			size = 2 + int(binary.BigEndian.Uint16(h[0:2]))
		default:
			return f, 0, errEventStream
		}
		if len(h) < size {
			return f, 0, errEventStream
		}
		if typ == 7 {
			switch name {
			case ":message-type":
				f.messageType = string(h[2:size])
			case ":event-type":
				f.eventType = string(h[2:size])
			}
		}
		h = h[size:]
	}
	f.payload = msg[12+hlen : total-4]
	return f, int(total), nil
}

// usagePayload is what an event's usage is read from: a streamed
// invoke's model chunk, decoded, or the event's own JSON.
func (f eventFrame) usagePayload() []byte {
	var v struct {
		Bytes *string `json:"bytes"`
	}
	if json.Unmarshal(f.payload, &v) == nil && v.Bytes != nil {
		if inner, err := base64.StdEncoding.DecodeString(*v.Bytes); err == nil {
			return inner
		}
	}
	return f.payload
}

// bedrockHeaderUsage reads the token counts Bedrock reports in a
// response's headers, for any model.
func bedrockHeaderUsage(hm *corev3.HeaderMap) (policy.Usage, bool) {
	count := func(name string) (int64, bool) {
		v := strings.TrimSpace(headerValue(hm, "x-amzn-bedrock-"+name+"-token-count"))
		n, err := strconv.ParseInt(v, 10, 64)
		return max(n, 0), err == nil
	}
	in, okIn := count("input")
	out, okOut := count("output")
	if !okIn && !okOut {
		return policy.Usage{}, false
	}
	cr, _ := count("cache-read-input")
	cw, _ := count("cache-write-input")
	return policy.Usage{Input: in, Output: out, CacheRead: cr, CacheWrite: cw}, true
}

// sigV4SignedHeaders is the headers an AWS Signature Version 4
// Authorization header names as signed, lower-cased; nil if it is not one.
func sigV4SignedHeaders(authz string) map[string]bool {
	alg, rest, ok := strings.Cut(strings.TrimSpace(authz), " ")
	if !ok || alg != "AWS4-HMAC-SHA256" {
		return nil
	}
	for _, part := range strings.Split(rest, ",") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(part), "SignedHeaders="); ok {
			m := map[string]bool{}
			for _, h := range strings.Split(v, ";") {
				m[strings.ToLower(strings.TrimSpace(h))] = true
			}
			return m
		}
	}
	return map[string]bool{}
}
