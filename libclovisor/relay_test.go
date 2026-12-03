// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

package clovisor

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

func TestParseRelayUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"api.anthropic.com":                     "https://api.anthropic.com:443",
		"https://API.example.com:8443/":         "https://api.example.com:8443",
		"http://mock.ns.svc.cluster.local":      "http://mock.ns.svc.cluster.local:80",
		"http://mock.ns.svc.cluster.local:8080": "http://mock.ns.svc.cluster.local:8080",
	} {
		u, err := ParseRelayUpstream(in)
		if err != nil || u.String() != want {
			t.Errorf("%s: %v %v, want %s", in, u, err, want)
		}
	}
	for _, in := range []string{"ftp://x", "https://x/v1", "10.0.0.1", "http://user@x", ""} {
		if u, err := ParseRelayUpstream(in); err == nil {
			t.Errorf("%q accepted: %v", in, u)
		}
	}
	if u, _ := ParseRelayUpstream("https://api.example.com:8443"); u.Authority() != "api.example.com:8443" {
		t.Errorf("authority %s", u.Authority())
	}
	if u, _ := ParseRelayUpstream("api.example.com"); u.Authority() != "api.example.com" {
		t.Errorf("authority %s", u.Authority())
	}
}

func TestRelayToken(t *testing.T) {
	r, err := NewRelay("relay.ns.svc.cluster.local", 0, []string{"api.example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { return now }
	tok := r.sign(0x4000000000000007, "abc123", "", "POST", "Relay.ns.svc.cluster.local", "/api.example.com/v1/x?y=1")
	cg, id, err := r.verify(tok, "POST", "relay.ns.svc.cluster.local", "/api.example.com/v1/x?y=1")
	if err != nil || cg != 0x4000000000000007 || id != "abc123" {
		t.Fatalf("verify: %x %s %v", cg, id, err)
	}
	for what, c := range map[string][3]string{
		"another path":   {tok, "POST", "/api.example.com/v1/z"},
		"another method": {tok, "GET", "/api.example.com/v1/x?y=1"},
		"another run":    {strings.Replace(tok, ".abc123.", ".abc124.", 1), "POST", "/api.example.com/v1/x?y=1"},
		"no token":       {"", "POST", "/api.example.com/v1/x?y=1"},
		"malformed":      {"v1.zz.abc.1.-.x", "POST", "/api.example.com/v1/x?y=1"},
		"another owner":  {strings.Replace(tok, ".-.", ".clovisor-1.", 1), "POST", "/api.example.com/v1/x?y=1"},
	} {
		if _, _, err := r.verify(c[0], c[1], "relay.ns.svc.cluster.local", c[2]); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	now = now.Add(RelayTokenMaxAge + time.Second)
	if _, _, err := r.verify(tok, "POST", "relay.ns.svc.cluster.local", "/api.example.com/v1/x?y=1"); err == nil || !strings.Contains(err.Error(), "old") {
		t.Errorf("stale token: %v", err)
	}
	other, _ := NewRelay("relay.ns.svc.cluster.local", 0, []string{"api.example.com"}, "")
	if _, _, err := other.verify(tok, "POST", "relay.ns.svc.cluster.local", "/api.example.com/v1/x?y=1"); err == nil {
		t.Error("another key's token accepted")
	}

	// A key file is shared by replicas; a short one is refused.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "short"), []byte("too short"), 0o600)
	if _, err := NewRelay("relay", 0, []string{"api.example.com"}, filepath.Join(dir, "short")); err == nil {
		t.Error("a short key accepted")
	}
	os.WriteFile(filepath.Join(dir, "key"), []byte(strings.Repeat("k", 40)+"\n"), 0o600)
	a, err1 := NewRelay("relay", 0, []string{"api.example.com"}, filepath.Join(dir, "key"))
	b, err2 := NewRelay("relay", 0, []string{"api.example.com"}, filepath.Join(dir, "key"))
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if _, _, err := b.verify(a.sign(1, "r", "clovisor-0", "GET", "relay", "/api.example.com/"), "GET", "relay", "/api.example.com/"); err != nil {
		t.Errorf("replicas with one key: %v", err)
	}
}

// What the relay is for: an Actor's model calls, decided whole.
const relayProfile = `kind: AgentProfile
metadata: { name: rly }
spec:
  mode: enforce
  egress:
    default: deny
    rules:
      - name: model
        to: { fqdn: ["llm.example"], ports: [443] }
        http: { methods: [POST], paths: ["/v1/messages"] }
        action: allow
      - name: mock
        to: { fqdn: ["mock.ns.svc.cluster.local"], ports: [80] }
        action: allow
  content:
    - { name: keys, regex: "AKIA[0-9A-Z]{16}", action: deny, to: { fqdn: ["llm.example"] } }
`

const relayCeiling = `kind: ProfileCeiling
metadata: { name: rly }
spec:
  appliesTo: { atespace: team }
  default: rly
`

func TestRelay(t *testing.T) {
	dir := t.TempDir()
	reg := NewRunRegistry()
	events := make(chan AuditEvent, 256)
	api, err := NewRunAPIServer(filepath.Join(dir, "agent.sock"), nil, reg)
	if err != nil {
		t.Fatal(err)
	}
	api.Events = events
	api.SetPolicy(actorSet(t, relayProfile, relayCeiling))
	go api.Serve()
	defer api.Close()
	f, addr := startFakeControl(t)
	d, err := DialSubstrate(SubstrateOptions{Addr: addr, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	api.EnableActors(d, time.Hour)
	const relayHost = "clovisor.clovisor-system.svc.cluster.local"
	relay, err := NewRelay(relayHost, 80, []string{"llm.example", "http://mock.ns.svc.cluster.local"}, "")
	if err != nil {
		t.Fatal(err)
	}
	hook := NewExtProcServer(api, "", events)
	hook.Gateway = &SubstrateGateway{}
	hook.Directory = d
	hook.Relay = relay
	rx := NewExtProcServer(api, "", events)
	rx.Relayed = relay
	f.set(ActorInfo{ActorRef: ActorRef{"team", "a1"}, UID: "u-a1", Template: "agent", State: "RUNNING"})

	gwAttrs := func(dialed string) map[string]interface{} {
		return map[string]interface{}{"source.address": "envoy://internal_client_address/", "destination.address": "envoy://mitm_listener/",
			SubstrateActorAttr: spiffeActor("team", "a1"), SubstrateDialedAttr: dialed}
	}
	drain := func() (n int, last HTTPData) {
		for len(events) > 0 {
			if ev := <-events; ev.Type == EventHTTP {
				n, last = n+1, ev.Data.(HTTPData)
			}
		}
		return
	}

	// At the gateway: the hook passes it on, signed, with the Actor's
	// x-clovisor- headers gone, and records nothing.
	hookPass := func(method, path string, h map[string]string) map[string]string {
		t.Helper()
		req, hh := reqWith(gwAttrs("10.96.0.10:80"), method, relayHost, path, h)
		resp, st := hook.onHeaders(context.Background(), req, hh)
		if ir := resp.GetImmediateResponse(); ir != nil || st != nil {
			t.Fatalf("hook refused or held %s %s: %s", method, path, ir.GetBody())
		}
		m := resp.GetRequestHeaders().GetResponse().GetHeaderMutation()
		out := map[string]string{}
		for k, v := range h {
			out[k] = v
		}
		for _, k := range m.GetRemoveHeaders() {
			delete(out, k)
		}
		for _, s := range m.GetSetHeaders() {
			out[s.GetHeader().GetKey()] = string(s.GetHeader().GetRawValue())
		}
		return out
	}
	forged := map[string]string{RelayHeader: "v1.1.x.1.-.forged", "x-clovisor-other": "x", "content-type": "application/json"}
	sent := hookPass("POST", "/llm.example/v1/messages", forged)
	if sent[RelayHeader] == forged[RelayHeader] || sent["x-clovisor-other"] != "" || sent["content-type"] != "application/json" {
		t.Fatalf("the hook's headers: %v", sent)
	}
	if n, _ := drain(); n != 0 {
		t.Errorf("the hook recorded %d decisions on a request to the relay", n)
	}
	runID, runCg, ok := api.ActorRun("u-a1")
	if !ok {
		t.Fatal("no run for the Actor")
	}
	// The relay's own port, dialed: not the relay; decided by the profile.
	req, hh := reqWith(gwAttrs("10.96.0.10:8080"), "GET", relayHost, "/llm.example/v1/messages", nil)
	if resp, _ := hook.onHeaders(context.Background(), req, hh); resp.GetImmediateResponse() == nil {
		t.Error("the relay's name on another port was passed")
	}
	drain()

	// At the relay: the run is the signed one; the request is decided
	// against the upstream, and routed there.
	type result struct {
		code      int
		msg, run  string
		mut       *extprocv3.HeaderMutation
		clear     bool
		inspected bool
	}
	atRelay := func(method, path string, h map[string]string, body bool) result {
		t.Helper()
		req, hh := reqWith(map[string]interface{}{"source.address": "10.244.0.24:4000"}, method, relayHost, path, h)
		hh.EndOfStream = !body
		resp, st := rx.onHeaders(context.Background(), req, hh)
		if ir := resp.GetImmediateResponse(); ir != nil {
			var m map[string]interface{}
			json.Unmarshal(ir.GetBody(), &m)
			msg, _ := m["message"].(string)
			run, _ := m["run"].(string)
			return result{code: int(ir.GetStatus().GetCode()), msg: msg, run: run}
		}
		cr := resp.GetRequestHeaders().GetResponse()
		return result{mut: cr.GetHeaderMutation(), clear: cr.GetClearRouteCache(), inspected: st != nil}
	}
	set := func(m *extprocv3.HeaderMutation) map[string]string {
		out := map[string]string{}
		for _, s := range m.GetSetHeaders() {
			out[s.GetHeader().GetKey()] = string(s.GetHeader().GetRawValue())
		}
		return out
	}
	r := atRelay("POST", "/llm.example/v1/messages", sent, true)
	if r.code != 0 {
		t.Fatalf("relay refused an allowed request: %+v", r)
	}
	if s := set(r.mut); s[":authority"] != "llm.example" || s[":path"] != "/v1/messages" || s[relaySchemeHeader] != "https" || !r.clear {
		t.Errorf("routing: %v clear=%v", s, r.clear)
	}
	if !strings.Contains(strings.Join(r.mut.GetRemoveHeaders(), ","), RelayHeader) {
		t.Errorf("the token is not removed: %v", r.mut.GetRemoveHeaders())
	}
	// Content rules cover the upstream: the body is held, as on a node,
	// not refused for want of it as beside the gateway.
	if !r.inspected {
		t.Error("the relay did not inspect the body content rules cover")
	}
	if n, d := drain(); n != 1 || !d.Relay || d.Host != "llm.example" || d.Port != 443 || d.Path != "/v1/messages" || d.Rule != "model" {
		t.Errorf("recorded %d: %+v", n, d)
	} else if httpNote(d) != "via the relay" {
		t.Errorf("note %q", httpNote(d))
	}

	// Cleartext upstreams in the cluster; the query string goes along.
	sent = hookPass("GET", "/mock.ns.svc.cluster.local/v1/models?x=1", nil)
	r = atRelay("GET", "/mock.ns.svc.cluster.local/v1/models?x=1", sent, false)
	if s := set(r.mut); r.code != 0 || s[":authority"] != "mock.ns.svc.cluster.local" || s[":path"] != "/v1/models?x=1" || s[relaySchemeHeader] != "http" {
		t.Errorf("cleartext upstream: %+v %v", r, s)
	}
	drain()

	// Refused by the profile against the upstream, narrated, in the run.
	sent = hookPass("GET", "/llm.example/v1/files", nil)
	if r := atRelay("GET", "/llm.example/v1/files", sent, false); r.code != 403 || r.run != runID || !strings.Contains(r.msg, "rly") {
		t.Errorf("denied path: %+v", r)
	}
	if n, d := drain(); n != 1 || d.Decision != "deny" || !d.Relay || d.Host != "llm.example" {
		t.Errorf("recorded %d: %+v", n, d)
	}
	// An upstream the relay does not serve: 404, naming the ones it does.
	sent = hookPass("GET", "/elsewhere.example/x", nil)
	if r := atRelay("GET", "/elsewhere.example/x", sent, false); r.code != 404 || !strings.Contains(r.msg, "https://llm.example:443") {
		t.Errorf("unknown upstream: %+v", r)
	}
	drain()

	// Unsigned, or signed for another request: refused, in no run.
	for what, c := range map[string]struct {
		path string
		h    map[string]string
	}{
		"no token":                {"/llm.example/v1/messages", map[string]string{"content-type": "application/json"}},
		"a forged token":          {"/llm.example/v1/messages", forged},
		"another request's token": {"/llm.example/v1/other", hookPass("POST", "/llm.example/v1/messages", nil)},
	} {
		if r := atRelay("POST", c.path, c.h, false); r.code != 403 || r.run != "" || !strings.Contains(r.msg, "not signed") {
			t.Errorf("%s: %+v", what, r)
		}
	}
	if n, _ := drain(); n != 0 {
		t.Errorf("unsigned requests recorded in a run: %d", n)
	}

	// A run that has ended takes no more requests, signed or not.
	sent = hookPass("POST", "/llm.example/v1/messages", nil)
	api.EndRunFor(runID, "test")
	if r := atRelay("POST", "/llm.example/v1/messages", sent, false); r.code != 403 || !strings.Contains(r.msg, "ended") {
		t.Errorf("ended run: %+v", r)
	}
	_ = runCg
}

func TestRelayBootstrap(t *testing.T) {
	var ups []RelayUpstream
	for _, s := range []string{"api.anthropic.com", "https://llm.example:8443", "http://mockmodel.egress-target.svc.cluster.local"} {
		u, err := ParseRelayUpstream(s)
		if err != nil {
			t.Fatal(err)
		}
		ups = append(ups, u)
	}
	b, err := RelayBootstrap(RelayEnvoyConfig{Listen: netip.MustParseAddrPort("0.0.0.0:8080"),
		ExtProcSocket: "/run/r/extproc.sock", AdminSocket: "/run/r/admin.sock", UpstreamCA: DefaultRelayUpstreamCA, Upstreams: ups})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"allow_all_routing": true`, `"allow_mode_override": true`, `"x-clovisor-relay"`,
		`"cluster": "relay_tls"`, `"cluster": "relay_plain"`, `"auto_san_validation": true`, `"port_value": 8080`} {
		if !strings.Contains(s, want) {
			t.Errorf("bootstrap lacks %s", want)
		}
	}
	// Envoy routes to the configured authorities alone, each on its own
	// scheme: no virtual host takes any other.
	var boot struct {
		StaticResources struct {
			Listeners []struct {
				FilterChains []struct {
					Filters []struct {
						TypedConfig struct {
							RouteConfig struct {
								VirtualHosts []struct {
									Domains []string
									Routes  []struct {
										Match struct {
											Headers []struct {
												StringMatch struct{ Exact string } `json:"string_match"`
											}
										}
										Route struct{ Cluster string }
									}
								} `json:"virtual_hosts"`
							} `json:"route_config"`
						} `json:"typed_config"`
					}
				} `json:"filter_chains"`
			}
		} `json:"static_resources"`
	}
	if err := json.Unmarshal(b, &boot); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, vh := range boot.StaticResources.Listeners[0].FilterChains[0].Filters[0].TypedConfig.RouteConfig.VirtualHosts {
		if len(vh.Domains) != 1 || len(vh.Routes) != 1 || len(vh.Routes[0].Match.Headers) != 1 {
			t.Fatalf("virtual host %+v", vh)
		}
		r := vh.Routes[0]
		got[vh.Domains[0]] = r.Match.Headers[0].StringMatch.Exact + " " + r.Route.Cluster
	}
	want := map[string]string{
		"api.anthropic.com":                         "https relay_tls",
		"llm.example:8443":                          "https relay_tls",
		"mockmodel.egress-target.svc.cluster.local": "http relay_plain",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts %v, want %v", got, want)
	}
	if _, err := RelayBootstrap(RelayEnvoyConfig{}); err == nil {
		t.Error("an empty config rendered")
	}
	if _, err := RelayBootstrap(RelayEnvoyConfig{Listen: netip.MustParseAddrPort("0.0.0.0:8080"),
		ExtProcSocket: "/x", AdminSocket: "/y", UpstreamCA: "/z"}); err == nil {
		t.Error("a config with no upstreams rendered")
	}
}

// What the relay is for (milestone 8.2): the rules beside the gateway
// refuses for want of the body, a response or a person, enforced as on a
// node, for an enforcing profile and an audit one.
const relayBodyProfile = `kind: AgentProfile
metadata: { name: rbody }
spec:
  mode: enforce
  egress:
    default: deny
    rules:
      - name: model
        to: { fqdn: ["llm.example"], ports: [443] }
        http: { methods: [POST], paths: ["/v1/messages"] }
        model: { allow: ["small-*"] }
        budget: { tokens: 20 }
        action: allow
      - name: hold
        to: { fqdn: ["llm.example"], ports: [443] }
        http: { methods: [POST], paths: ["/v1/ask"] }
        ask: { timeout: 30s }
        action: ask
  content:
    - { name: keys, regex: "AKIA[0-9A-Z]{16}", action: deny, to: { fqdn: ["llm.example"] }, message: "No keys to the model." }
`

const relayBodyCeilings = `kind: ProfileCeiling
metadata: { name: rbody }
spec:
  appliesTo: { atespace: team }
  default: rbody
`

const relayAuditProfile = `kind: AgentProfile
metadata: { name: raud }
spec:
  mode: audit
  egress:
    default: deny
    rules:
      - name: model
        to: { fqdn: ["llm.example"], ports: [443] }
        http: { methods: [POST], paths: ["/v1/messages"] }
        model: { allow: ["small-*"] }
        action: allow
  content:
    - { name: keys, regex: "AKIA[0-9A-Z]{16}", action: deny, to: { fqdn: ["llm.example"] } }
`

const relayAuditCeiling = `kind: ProfileCeiling
metadata: { name: raud }
spec:
  appliesTo: { atespace: aud }
  default: raud
`

func TestRelayBodies(t *testing.T) {
	dir := t.TempDir()
	reg := NewRunRegistry()
	events := make(chan AuditEvent, 512)
	api, err := NewRunAPIServer(filepath.Join(dir, "agent.sock"), nil, reg)
	if err != nil {
		t.Fatal(err)
	}
	api.Events = events
	api.Asks = NewAskQueue()
	api.SetPolicy(actorSet(t, relayBodyProfile, relayBodyCeilings, relayAuditProfile, relayAuditCeiling))
	go api.Serve()
	defer api.Close()
	f, addr := startFakeControl(t)
	d, err := DialSubstrate(SubstrateOptions{Addr: addr, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	api.EnableActors(d, time.Hour)
	const relayHost = "clovisor.clovisor-system.svc.cluster.local"
	relay, err := NewRelay(relayHost, 80, []string{"llm.example"}, "")
	if err != nil {
		t.Fatal(err)
	}
	hook := NewExtProcServer(api, "", events)
	hook.Gateway, hook.Directory, hook.Relay = &SubstrateGateway{}, d, relay
	rx := NewExtProcServer(api, "", events)
	rx.Relayed, rx.Asks = relay, api.Asks
	store, _ := OpenCounterStore("")
	rx.Budgets = NewBudgetLedger(api, store)
	f.set(ActorInfo{ActorRef: ActorRef{"team", "a1"}, UID: "u-a1", Template: "agent", State: "RUNNING"})
	f.set(ActorInfo{ActorRef: ActorRef{"aud", "a2"}, UID: "u-a2", Template: "agent", State: "RUNNING"})

	type exchange struct {
		code int
		msg  string
	}
	// call sends a request from an Actor through the gateway's hook and
	// the relay, and answers it with usage if it goes upstream.
	call := func(atespace, name, path, body string) exchange {
		t.Helper()
		gw := map[string]interface{}{"source.address": "envoy://internal_client_address/", "destination.address": "envoy://mitm_listener/",
			SubstrateActorAttr: spiffeActor(atespace, name), SubstrateDialedAttr: "10.96.0.10:80"}
		req, hh := reqWith(gw, "POST", relayHost, "/llm.example"+path, map[string]string{"content-type": "application/json"})
		hh.EndOfStream = body == ""
		resp, _ := hook.onHeaders(context.Background(), req, hh)
		if code, msg := status(resp); code != 0 {
			t.Fatalf("the hook refused %s: %d %s", path, code, msg)
		}
		h := map[string]string{"content-type": "application/json"}
		for _, s := range resp.GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
			h[s.GetHeader().GetKey()] = string(s.GetHeader().GetRawValue())
		}
		req, hh = reqWith(map[string]interface{}{"source.address": "10.244.0.24:4000"}, "POST", relayHost, "/llm.example"+path, h)
		hh.EndOfStream = body == ""
		resp, st := rx.onHeaders(context.Background(), req, hh)
		defer st.done(rx)
		if code, msg := status(resp); code != 0 || body == "" {
			return exchange{code, msg}
		}
		if st == nil || st.body == nil {
			t.Fatalf("%s: the relay did not hold the body", path)
		}
		_, r := rx.onBody(st, []byte(body), true)
		if code, msg := status(r); code != 0 {
			return exchange{code, msg}
		}
		if b := st.budgetStream(); b != nil {
			rx.onBudgetResponseHeaders(b, respHeadersStatus("200", "application/json"))
			rx.onBudgetResponseBody(b, []byte(`{"model":"small-1","usage":{"input_tokens":10,"output_tokens":5}}`), true)
		}
		return exchange{}
	}
	msg := func(model, text string) string {
		return `{"model":"` + model + `","messages":[{"role":"user","content":"` + text + `"}]}`
	}

	// Content: the body is read, and a key in it refused, narrated.
	if r := call("team", "a1", "/v1/messages", msg("small-1", "AKIAABCDEFGHIJKLMNOP")); r.code != 403 || !strings.Contains(r.msg, "No keys to the model.") {
		t.Errorf("a key in the body: %+v", r)
	}
	// Model list: from the body.
	if r := call("team", "a1", "/v1/messages", msg("big-1", "hi")); r.code != 403 || !strings.Contains(r.msg, "big-1") {
		t.Errorf("a model the rule does not allow: %+v", r)
	}
	// Budget: charged from each response's usage (15 tokens), refused
	// once 20 are spent.
	for i := 1; i <= 2; i++ {
		if r := call("team", "a1", "/v1/messages", msg("small-1", "hi")); r.code != 0 {
			t.Fatalf("call %d within the budget: %+v", i, r)
		}
	}
	if r := call("team", "a1", "/v1/messages", msg("small-1", "hi")); r.code != 403 || !strings.Contains(strings.ToLower(r.msg), "budget") {
		t.Errorf("past the budget: %+v", r)
	}
	// Ask: held for a person, who approves it from the run API.
	done := make(chan exchange, 1)
	go func() { done <- call("team", "a1", "/v1/ask", "") }()
	p := waitPending(t, api.Asks, 1)
	rc, err := DialRunAPI(filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := rc.DecideAsk(p[0].ID, true, false); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if r := <-done; r.code != 0 {
		t.Errorf("an approved ask: %+v", r)
	}
	// Each recorded via the relay, in the Actor's run.
	contentEvents(events)

	// Audit: nothing refused; the content rule's would-deny is a real
	// match, not "(needs the body)" as beside the gateway.
	if r := call("aud", "a2", "/v1/messages", msg("small-1", "AKIAABCDEFGHIJKLMNOP")); r.code != 0 {
		t.Errorf("audit, a key in the body: %+v", r)
	}
	var hit *ContentHitData
	for _, c := range contentEvents(events) {
		for i := range c.Hits {
			if c.Hits[i].Rule == "keys" {
				hit = &c.Hits[i]
			}
			if c.Hits[i].Rule == gatewayBodyRule {
				t.Errorf("a would-deny for want of the body, through the relay: %+v", c)
			}
		}
	}
	if hit == nil || hit.Enforced || hit.Action != "deny" {
		t.Errorf("audit content hit: %+v", hit)
	}
}

// Remote MCP through the relay (milestone 8.3): the server's messages and
// answers, which the gateway does not send Clovisor, read at the relay.
const relayMCPProfile = `kind: AgentProfile
metadata: { name: rmcp }
spec:
  mode: enforce
  egress:
    default: deny
    rules:
      - { name: mcp-host, to: { fqdn: ["mcp.example"], ports: [443] }, action: allow }
  mcp:
    default: deny
    servers:
      - name: tools
        match: { fqdn: "mcp.example" }
        tools: { allow: ["search*", "get_*"], deny: ["delete_*"] }
        pin_tool_definitions: true
    sampling: { action: deny, message: "No sampling for the Actor." }
`

const relayMCPCeiling = `kind: ProfileCeiling
metadata: { name: rmcp }
spec:
  appliesTo: { atespace: team }
  default: rmcp
`

func TestRelayMCP(t *testing.T) {
	dir := t.TempDir()
	events := make(chan AuditEvent, 256)
	api, err := NewRunAPIServer(filepath.Join(dir, "agent.sock"), nil, NewRunRegistry())
	if err != nil {
		t.Fatal(err)
	}
	api.Events = events
	api.SetPolicy(actorSet(t, relayMCPProfile, relayMCPCeiling))
	go api.Serve()
	defer api.Close()
	f, addr := startFakeControl(t)
	d, err := DialSubstrate(SubstrateOptions{Addr: addr, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	api.EnableActors(d, time.Hour)
	const relayHost = "clovisor.clovisor-system.svc.cluster.local"
	relay, err := NewRelay(relayHost, 80, []string{"mcp.example"}, "")
	if err != nil {
		t.Fatal(err)
	}
	hook := NewExtProcServer(api, "", events)
	hook.Gateway, hook.Directory, hook.Relay = &SubstrateGateway{}, d, relay
	rx := NewExtProcServer(api, "", events)
	rx.Relayed = relay
	if rx.Pins, err = OpenPinStore(filepath.Join(dir, "pins.json")); err != nil {
		t.Fatal(err)
	}
	f.set(ActorInfo{ActorRef: ActorRef{"team", "a1"}, UID: "u-a1", Template: "agent", State: "RUNNING"})
	gw := map[string]interface{}{"source.address": "envoy://internal_client_address/", "destination.address": "envoy://mitm_listener/",
		SubstrateActorAttr: spiffeActor("team", "a1")}

	// Beside the gateway alone, MCP to the server is refused.
	gw[SubstrateDialedAttr] = "10.0.0.9:443"
	req, hh := reqWith(gw, "POST", "mcp.example", "/mcp", map[string]string{"content-type": "application/json"})
	hh.EndOfStream = false
	if resp, _ := hook.onHeaders(context.Background(), req, hh); resp.GetImmediateResponse() == nil {
		t.Fatal("MCP beside the gateway alone was not refused")
	}
	var mcpCgs []uint64
	drainEvents := func() []MCPData {
		var out []MCPData
		for len(events) > 0 {
			ev := <-events
			if m, ok := ev.Data.(MCPData); ok {
				out = append(out, m)
				mcpCgs = append(mcpCgs, ev.RunCgroupID)
			}
		}
		return out
	}
	drainEvents()

	// Through the relay: the JSON-RPC is inspected.
	open := func() *remoteMCP {
		t.Helper()
		gw[SubstrateDialedAttr] = "10.96.0.10:80"
		req, hh := reqWith(gw, "POST", relayHost, "/mcp.example/mcp", map[string]string{"content-type": "application/json"})
		hh.EndOfStream = false
		resp, _ := hook.onHeaders(context.Background(), req, hh)
		h := map[string]string{"content-type": "application/json"}
		for _, s := range resp.GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
			h[s.GetHeader().GetKey()] = string(s.GetHeader().GetRawValue())
		}
		req, hh = reqWith(map[string]interface{}{"source.address": "10.244.0.24:4000"}, "POST", relayHost, "/mcp.example/mcp", h)
		hh.EndOfStream = false
		resp, st := rx.onHeaders(context.Background(), req, hh)
		if code, msg := status(resp); code != 0 {
			t.Fatalf("relay refused MCP: %d %s", code, msg)
		}
		m := st.remoteMCP()
		if m == nil || resp.GetModeOverride().GetRequestBodyMode().String() != "STREAMED" ||
			resp.GetModeOverride().GetResponseBodyMode().String() != "STREAMED" {
			t.Fatalf("the relay did not inspect MCP: %v", resp.GetModeOverride())
		}
		if s := set(resp.GetRequestHeaders().GetResponse().GetHeaderMutation()); s[":authority"] != "mcp.example" || s[":path"] != "/mcp" {
			t.Fatalf("routing: %v", s)
		}
		return m
	}
	m := open()
	r := rx.onMCPRequestBody(m, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_repo"}}`))
	if b := string(r.GetImmediateResponse().GetBody()); !strings.Contains(b, `"isError":true`) || !strings.Contains(b, "rmcp") {
		t.Errorf("a denied tool call: %s", b)
	}
	m = open()
	if r := rx.onMCPRequestBody(m, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search"}}`)); r.GetImmediateResponse() != nil {
		t.Error("an allowed tool call answered in place")
	}
	m = open()
	rx.onMCPRequestBody(m, []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	rx.onMCPResponseHeaders(m, respHeaders("application/json"))
	got := mutated(t, rx.onMCPResponseBody(m, []byte(toolsResult(3, "", "search", "delete_repo", "get_file")), true))
	if !strings.Contains(got, "search") || !strings.Contains(got, "get_file") || strings.Contains(got, "delete_repo") {
		t.Errorf("tools/list through the relay: %s", got)
	}
	m = open()
	rx.onMCPRequestBody(m, []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search"}}`))
	rx.onMCPResponseHeaders(m, respHeaders("text/event-stream"))
	stream := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"s1\",\"method\":\"sampling/createMessage\",\"params\":{}}\n\n" +
		"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"content\":[]}}\n\n"
	if got := mutated(t, rx.onMCPResponseBody(m, []byte(stream), true)); strings.Contains(got, "sampling/createMessage") || !strings.Contains(got, `"id":4`) {
		t.Errorf("sampling through the relay: %s", got)
	}
	var kinds []string
	_, runCg, _ := api.ActorRun("u-a1")
	mcpCgs = nil
	for _, e := range drainEvents() {
		kinds = append(kinds, e.Method+" "+e.Name+" "+e.Decision)
	}
	for _, cg := range mcpCgs {
		if cg != runCg {
			t.Errorf("an MCP event in run %x, not the Actor's %x", cg, runCg)
		}
	}
	j := strings.Join(kinds, ";")
	for _, want := range []string{"tools/call delete_repo deny", "tools/call search allow", "sampling/createMessage  deny"} {
		if !strings.Contains(j, want) {
			t.Errorf("no %q in the MCP events: %s", want, j)
		}
	}
}

func set(m *extprocv3.HeaderMutation) map[string]string {
	out := map[string]string{}
	for _, s := range m.GetSetHeaders() {
		out[s.GetHeader().GetKey()] = string(s.GetHeader().GetRawValue())
	}
	return out
}
