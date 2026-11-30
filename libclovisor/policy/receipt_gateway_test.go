// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

package policy

import (
	"regexp"
	"strings"
	"testing"
)

// A profile with a rule of each kind, as an Actor's.
const gatewayProfile = `kind: AgentProfile
metadata: { name: wide }
spec:
  mode: enforce
  egress:
    default: deny
    rules:
      - name: model
        to: { fqdn: ["api.example.com"] }
        http: { methods: [POST], paths: ["/v1/*"] }
        model: { allow: ["small-*"] }
        action: allow
      - { name: spend, to: { fqdn: ["llm.example.com"] }, budget: { tokens: 1000 }, action: allow }
      - { name: pypi, to: { fqdn: ["pypi.org"] }, action: ask }
      - { name: gh, to: { fqdn: ["api.github.com"] }, http: { methods: [GET] }, action: allow }
      - { name: search, to: { fqdn: ["search.example.com"] }, action: rate-limit, rate: { requests: 2, per: 1m } }
      - { name: hosts, to: { fqdn: ["files.example.com"], ports: [443] }, action: allow }
      - { name: no-evil, to: { fqdn: ["evil.example"] }, action: deny, message: "No evil." }
      - { name: mcp-host, to: { fqdn: ["mcp.example.com"] }, http: { methods: [POST] }, action: allow }
  content:
    - { name: aws-keys, regex: "AKIA[0-9A-Z]{16}", action: deny }
  mcp:
    default: deny
    servers:
      - { name: tools, match: { fqdn: "mcp.example.com" } }
      - { name: fs, match: { stdio: "fs-server" } }
  exec:
    default: allow
    audit_only: true
  limits:
    connections_per_min: 60
    duration: 30m
`

const gatewayCeilings = `kind: ProfileCeiling
metadata: { name: by-template }
spec:
  appliesTo: { atespace: team, actorTemplate: coder }
  default: wide
---
kind: ProfileCeiling
metadata: { name: by-atespace }
spec:
  appliesTo: { atespace: team }
  default: narrow
`

const gatewayNarrow = `kind: AgentProfile
metadata: { name: narrow }
spec:
  mode: audit
  egress: { default: deny }
`

func gatewaySet(t *testing.T) *Set {
	t.Helper()
	var ps []*AgentProfile
	var cs []*ProfileCeiling
	for _, d := range append([]string{gatewayProfile, gatewayNarrow}, strings.Split(gatewayCeilings, "---\n")...) {
		p, c, err := ParseDocument([]byte(d))
		if err != nil {
			t.Fatal(err)
		}
		if p != nil {
			ps = append(ps, p)
		}
		if c != nil {
			cs = append(cs, c)
		}
	}
	none := func(string) (int, error) { return 0, ErrNoCeiling }
	s, diags := NewSet(Options{Mode: ExplicitProxy, Actors: true}, ps, cs, none, none)
	if len(diags) > 0 {
		t.Fatal(diags)
	}
	return s
}

// The receipt for an ActorTemplate (milestone 7.6): the ceiling and profile
// an Actor of it gets, and each rule where Clovisor beside Substrate's
// gateway enforces it, refuses what it covers, or cannot.
func TestActorReceipt(t *testing.T) {
	s := gatewaySet(t)
	r, err := s.ResolveActor("team", "coder")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	t.Log("\n" + out)
	row := func(rule string) string {
		t.Helper()
		m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(rule) + `  +(.*)$`).FindStringSubmatch(out)
		if m == nil {
			t.Errorf("no row for %s", rule)
			return ""
		}
		return m[1]
	}
	for rule, want := range map[string]string{
		"(egress default)":           "Clovisor, on request headers +deny what no rule matches",
		"model":                      "refused with a body +its model is not sent",
		"spend":                      "refused with a body +its usage is not sent",
		"pypi":                       "refused +an ask cannot be held",
		"gh":                         "Clovisor, on request headers +host, dialed port, method and path",
		"search":                     "Clovisor, on request headers +host and dialed port, per request; rate counted per request",
		"hosts":                      "Clovisor, on request headers +host and dialed port, per request$",
		"no-evil":                    "Clovisor, on request headers +.*narrated: No evil.",
		"content/aws-keys":           "refused +requests with a body",
		"mcp/tools":                  "refused +requests to this server",
		"mcp (default deny)":         "refused +requests to the MCP servers listed",
		"mcp/fs":                     "not enforced +there is no local MCP gateway",
		"limits/connections_per_min": "counts the Actor's requests, not its connections",
		"limits/duration":            "bounds a run, not the Actor",
	} {
		if got := row(rule); !regexp.MustCompile(want).MatchString(got) {
			t.Errorf("%s: %q, want /%s/", rule, got, want)
		}
	}
	if !regexp.MustCompile(`(?m)^exec \(default allow\) +not enforced +no kernel part`).MatchString(out) {
		t.Error("exec is not reported as unenforced")
	}
	for _, want := range []string{
		"Ceiling     by-template (default of ceiling by-template)",
		"Profile     wide@sha256:",
		"Substrate's EgressPolicy for the Actor decides first",
		"tls_passthrough rules) never reaches Clovisor",
		"Refused: what these rules cover",
		"Not enforced: these rules need the node's kernel, or its local MCP gateway",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("receipt lacks %q", want)
		}
	}

	// Another template in the atespace: the atespace's ceiling.
	r, _ = s.ResolveActor("team", "other")
	b.Reset()
	r.Write(&b)
	if !strings.Contains(b.String(), "Ceiling     by-atespace") || !strings.Contains(b.String(), "Mode        audit") ||
		strings.Contains(b.String(), "Refused:") {
		t.Errorf("atespace receipt:\n%s", b.String())
	}
	// The same rules under audit: they would deny, and pass.
	audit := strings.Replace(gatewayProfile, "mode: enforce", "mode: audit", 1)
	p, _, err := ParseDocument([]byte(audit))
	if err != nil {
		t.Fatal(err)
	}
	_, c, _ := ParseDocument([]byte(strings.Split(gatewayCeilings, "---\n")[0]))
	none := func(string) (int, error) { return 0, ErrNoCeiling }
	as, diags := NewSet(Options{Mode: ExplicitProxy, Actors: true}, []*AgentProfile{p}, []*ProfileCeiling{c}, none, none)
	if len(diags) > 0 {
		t.Fatal(diags)
	}
	r, _ = as.ResolveActor("team", "coder")
	b.Reset()
	r.Write(&b)
	for _, re := range []string{`(?m)^model +would deny with a body `, `(?m)^content/aws-keys +would deny `, `(?m)^mcp/tools +would deny `,
		`Would deny: the profile is audit-only`} {
		if !regexp.MustCompile(re).MatchString(b.String()) {
			t.Errorf("audit receipt lacks /%s/:\n%s", re, b.String())
		}
	}
	if strings.Contains(b.String(), "Refused:") {
		t.Errorf("audit receipt says refused:\n%s", b.String())
	}
	// No ceiling: unprofiled.
	r, err = s.ResolveActor("elsewhere", "coder")
	b.Reset()
	if err != nil || r.Write(&b) != nil || !strings.Contains(b.String(), "no ceiling covers it") {
		t.Errorf("uncovered Actor: %v\n%s", err, b.String())
	}
}

// With the relay (milestone 8.2): rules whose hosts it serves are enforced
// there, whole; a rule on some of them says so, and keeps its place for
// the rest.
func TestActorReceiptRelay(t *testing.T) {
	s := gatewaySet(t)
	r, err := s.ResolveActor("team", "coder")
	if err != nil {
		t.Fatal(err)
	}
	r.Relayed = []string{"api.example.com", "llm.example.com", "pypi.org", "mcp.example.com"}
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	t.Log("\n" + out)
	for rule, want := range map[string]string{
		"model":              "Clovisor, at the relay +its model read from the request at the relay; host, method and path$",
		"spend":              "Clovisor, at the relay +charged from the responses' usage at the relay$",
		"pypi":               "Clovisor, at the relay +held at the relay for a person .*after 2m0s, deny$",
		"content/aws-keys":   "refused +requests with a body.*; at the relay for api.example.com, llm.example.com, pypi.org, mcp.example.com$",
		"gh":                 "Clovisor, on request headers +host, dialed port, method and path",
		"mcp/fs":             "not enforced",
		"mcp/tools":          "Clovisor, at the relay +MCP messages and their answers read at the relay",
		"mcp-host":           "Clovisor, at the relay +host, method and path$",
		"mcp (default deny)": "Clovisor, at the relay +MCP messages",
	} {
		m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(rule) + `  +(.*)$`).FindStringSubmatch(out)
		if m == nil || !regexp.MustCompile(want).MatchString(m[1]) {
			t.Errorf("%s: %v, want /%s/", rule, m, want)
		}
	}
	for _, want := range []string{"Relay       for api.example.com, llm.example.com, pypi.org, mcp.example.com", "At the relay for some hosts"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q", want)
		}
	}
}
