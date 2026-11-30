// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

package policy

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// ActorReceipt is the enforcement receipt for an ActorTemplate (milestone
// 7.6): which ceiling and profile its Actors get, and where each of the
// profile's rules is enforced with Clovisor beside Agent Substrate's
// egress gateway, which sends Clovisor request headers only.
type ActorReceipt struct {
	Atespace, Template string
	// Binding is what an Actor of the template is granted; nil if no
	// ceiling covers it.
	Binding *Binding
	// Relayed are the hosts Clovisor's relay serves (milestone 8.2), for
	// agents whose base URL names it: rules on them are enforced there,
	// whole, as on a node.
	Relayed []string
}

// Gateway placements: what Clovisor does with a rule beside Substrate's
// gateway.
const (
	gwHeaders = "Clovisor, on request headers"
	gwRefused = "refused"
	gwBodies  = "refused with a body"
	// Under audit, what the profile needs a body for passes, recorded as
	// a would-deny: enforced, it would be refused.
	gwWould       = "would deny"
	gwWouldBodies = "would deny with a body"
	gwNotHere     = "not enforced"
	// Through the relay (milestone 8.2), what goes there is decided whole.
	gwRelay    = "Clovisor, at the relay"
	gwKernelNo = "no kernel part beside the gateway: the sandbox is gVisor's, and its egress Substrate's"
)

// ResolveActor binds an Actor of atespace and template, as the node agent
// does on its first request: it asks for nothing, so its ceiling's default
// applies.
func (s *Set) ResolveActor(atespace, template string) (*ActorReceipt, error) {
	r := &ActorReceipt{Atespace: atespace, Template: template}
	b, err := s.Resolve(Caller{UID: -1, Atespace: atespace, ActorTemplate: template}, "")
	switch {
	case err == ErrNoCeiling:
		return r, nil
	case err != nil:
		return nil, err
	}
	r.Binding = b
	return r, nil
}

// Write prints the receipt.
func (r *ActorReceipt) Write(w io.Writer) error {
	var b strings.Builder
	p := func(format string, a ...interface{}) { fmt.Fprintf(&b, format+"\n", a...) }
	p("Actor       of ActorTemplate %s in atespace %s", r.Template, r.Atespace)
	if r.Binding == nil {
		p("Profile     none: no ceiling covers it. Its requests are recorded in its run and")
		p("            not decided by Clovisor; Substrate's EgressPolicy alone applies.")
		_, err := io.WriteString(w, b.String())
		return err
	}
	cp := r.Binding.Granted()
	p("Ceiling     %s (%s)", r.Binding.Ceiling, r.Binding.Reason)
	p("Deployment  beside Agent Substrate's egress gateway (Substrate identity)")
	p("Identity    the Actor Substrate's gateway verified on its CONNECT, from its certificate:")
	p("            enforcement-grade. The run is the Actor's UID, across suspend, resume,")
	p("            Worker moves and Clovisor restarts.")
	p("Order       Substrate's EgressPolicy for the Actor decides first; Clovisor decides what it")
	p("            allowed. Neither can allow what the other refuses.")
	p("Sees        cleartext HTTP, and TLS Substrate terminates (its https rules): request")
	p("            headers only, with the port the Actor dialed. TLS Substrate passes through")
	p("            (tls_passthrough rules) never reaches Clovisor.")
	p("Narration   a 403 whose JSON body and x-clovisor-denial header carry the rule's message.")
	p("Failing     closed: with Clovisor down, the gateway refuses the Actor's requests (500).")
	if len(r.Relayed) > 0 {
		p("Relay       for %s, named in the agent's base URL", strings.Join(r.Relayed, ", "))
		p("            (http://<relay>/<host>/<path>): those requests reach Clovisor whole, and are")
		p("            decided as on a node, bodies, responses and held asks included.")
	}
	p("")
	p("Profile     %s@%s", cp.Name, cp.Profile.ShortVersion())
	switch cp.Mode {
	case ModeAudit:
		p("Mode        audit: nothing is blocked; decisions are recorded as would-deny")
	case ModeAsk:
		p("Mode        ask: what the egress default would refuse is refused instead, since the")
		p("            gateway waits 2s for each answer and cannot hold a request for a person")
	default:
		p("Mode        %s", cp.Mode)
	}
	p("")
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RULE\tBESIDE THE GATEWAY\tNOTES")
	rules := map[string]*compiledRule{}
	for _, cr := range cp.Rules {
		rules[cr.Name] = cr
	}
	contents := map[string]*compiledContent{}
	for _, cc := range cp.content {
		contents["content/"+cc.name] = cc
	}
	relayed := map[string]bool{}
	for _, h := range r.Relayed {
		relayed[NormalizeHost(h)] = true
	}
	refused, would, unenforced, partial := 0, 0, 0, 0
	for _, pl := range cp.Placements {
		where, note := gatewayPlacement(cp, pl, rules[pl.Rule])
		var hosts []hostPattern
		if cr := rules[pl.Rule]; cr != nil {
			hosts = cr.hosts
		} else if cc := contents[pl.Rule]; cc != nil {
			hosts = cc.hosts
		} else if strings.HasPrefix(pl.Rule, "mcp/") || strings.HasPrefix(pl.Rule, "mcp (") {
			hosts = mcpHosts(cp, pl)
		}
		if all, some := relayedHosts(hosts, relayed); all && where != gwNotHere {
			where, note = gwRelay, relayNote(cp, pl, rules[pl.Rule])
		} else if len(some) > 0 && (where == gwRefused || where == gwBodies) {
			note += "; at the relay for " + strings.Join(some, ", ")
			partial++
		}
		if cp.Mode == ModeAudit {
			switch where {
			case gwRefused:
				where = gwWould
			case gwBodies:
				where = gwWouldBodies
			}
		}
		switch where {
		case gwRefused, gwBodies:
			refused++
		case gwWould, gwWouldBodies:
			would++
		case gwNotHere:
			unenforced++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", pl.Rule, where, note)
	}
	tw.Flush()
	if refused+would+unenforced > 0 {
		p("")
	}
	if refused > 0 {
		p("Refused: what these rules cover needs the request body, a response, or a person,")
		p("which Substrate's gateway does not give Clovisor. Clovisor refuses those requests")
		p("rather than pass them undecided.")
	}
	if would > 0 {
		p("Would deny: the profile is audit-only, so what these rules need the body, a")
		p("response or a person for passes, recorded in the run as a would-deny: enforced,")
		p("it would be refused for want of them.")
	}
	if partial > 0 {
		p("At the relay for some hosts: requests to those through the relay are decided")
		p("whole; to the others, as the row says.")
	}
	if unenforced > 0 {
		p("Not enforced: these rules need the node's kernel, or its local MCP gateway. Where")
		p("the Actor's pool has the sandbox audit, it records the sandbox's exec and connect,")
		p("without refusing.")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// gatewayPlacement says where pl is enforced beside the gateway, and how.
// cr is pl's egress rule, if it is one.
func gatewayPlacement(cp *CompiledProfile, pl Placement, cr *compiledRule) (where, note string) {
	rule := pl.Rule
	switch {
	case rule == "(egress default)":
		return gwHeaders, cp.DefaultAction + " what no rule matches"
	case rule == "(mode ask)":
		return gwRefused, "what the default would ask about is refused: the gateway waits 2s for each answer"
	case rule == "(quic)":
		return gwNotHere, "QUIC is Substrate's to allow or refuse"
	case strings.HasPrefix(rule, "content/"):
		return gwRefused, "requests with a body to these hosts: their bodies are not sent to Clovisor"
	case strings.HasPrefix(rule, "mcp (default"):
		return gwRefused, "requests to the MCP servers listed: their messages and answers are not sent to Clovisor"
	case rule == "mcp/sampling":
		return gwRefused, "requests to the MCP servers listed: their event streams are not sent to Clovisor"
	case strings.HasPrefix(rule, "mcp/"):
		if pl.Tier == "gateway" {
			return gwNotHere, "there is no local MCP gateway for Actors"
		}
		return gwRefused, "requests to this server: MCP messages and their answers are not sent to Clovisor"
	case strings.HasPrefix(rule, "exec"), strings.HasPrefix(rule, "unix/"), strings.HasPrefix(rule, "udp/"),
		strings.HasPrefix(rule, "icmp/"), strings.HasPrefix(rule, "observe/"), rule == "limits/egress_bytes":
		return gwNotHere, gwKernelNo
	case rule == "limits/connections_per_min":
		return gwHeaders, "counts the Actor's requests, not its connections"
	case rule == "limits/duration":
		return "Clovisor", "ends the Actor's run; its next request starts a new one, so this bounds a run, not the Actor"
	case cr == nil:
		return gwHeaders, strings.Join(pl.Notes, "; ")
	}
	var notes []string
	if cr.Action == ActionDeny && cr.Message != "" {
		notes = append(notes, "narrated: "+cr.Message)
	}
	switch {
	case cr.Action == ActionAsk:
		return gwRefused, "an ask cannot be held: the gateway waits 2s for each answer"
	case cr.models != nil || cr.budget != nil:
		what := "its model"
		if cr.models == nil {
			what = "its usage"
		} else if cr.budget != nil {
			what = "its model and usage"
		}
		notes = append([]string{what + " is not sent to Clovisor; requests without a body are decided by host, dialed port, method and path"}, notes...)
		return gwBodies, strings.Join(notes, "; ")
	case cr.http != nil:
		notes = append([]string{"host, dialed port, method and path, per request"}, notes...)
	default:
		notes = append([]string{"host and dialed port, per request"}, notes...)
	}
	if cr.Action == ActionRateLimit && cr.rate != nil {
		notes = append(notes, "rate counted per request")
	}
	return gwHeaders, strings.Join(notes, "; ")
}

// relayedHosts reports whether every host a rule names is one the relay
// serves, and which of them are. A wildcard or an address is not: the
// relay serves names.
func relayedHosts(hosts []hostPattern, relayed map[string]bool) (all bool, some []string) {
	if len(hosts) == 0 || len(relayed) == 0 {
		return false, nil
	}
	all = true
	for _, h := range hosts {
		if h.exact != "" && relayed[h.exact] {
			some = append(some, h.exact)
		} else {
			all = false
		}
	}
	return all, some
}

// relayNote says what the relay does with a rule whose hosts it serves.
func relayNote(cp *CompiledProfile, pl Placement, cr *compiledRule) string {
	rule := pl.Rule
	switch {
	case cr != nil:
		// An egress rule, whatever its name.
	case strings.HasPrefix(rule, "content/"):
		return "request bodies and query strings read at the relay"
	case rule == "mcp/sampling":
		return "the servers' event streams read at the relay: sampling requests decided there"
	case strings.HasPrefix(rule, "mcp/") || strings.HasPrefix(rule, "mcp ("):
		return "MCP messages and their answers read at the relay: tool calls decided, tools/list filtered (and pinned, if the server rule asks)"
	case cr == nil:
		return strings.Join(pl.Notes, "; ")
	}
	var notes []string
	switch {
	case cr.Action == ActionAsk && cr.ask != nil:
		then := "deny"
		if cr.ask.allowOnTimeout {
			then = "allow"
		}
		notes = append(notes, fmt.Sprintf("held at the relay for a person (agentctl pending, approve, deny); after %s, %s", cr.ask.timeout, then))
	case cr.Action == ActionAsk:
		notes = append(notes, "held at the relay for a person")
	}
	if cr.models != nil {
		notes = append(notes, "its model read from the request at the relay")
	}
	if cr.budget != nil {
		notes = append(notes, "charged from the responses' usage at the relay")
	}
	if cr.http != nil {
		notes = append(notes, "host, method and path")
	}
	if cr.Action == ActionDeny && cr.Message != "" {
		notes = append(notes, "narrated: "+cr.Message)
	}
	if len(notes) == 0 {
		notes = append(notes, "host and port")
	}
	return strings.Join(notes, "; ")
}

// mcpHosts are the remote MCP servers' hosts a placement covers: its
// server's, for mcp/<server>, or every remote server's, for the default
// and sampling. A stdio server has none: it is not the relay's.
func mcpHosts(cp *CompiledProfile, pl Placement) []hostPattern {
	if cp.mcp == nil || pl.Tier == "gateway" {
		return nil
	}
	name := strings.TrimPrefix(pl.Rule, "mcp/")
	all := name == "sampling" || strings.HasPrefix(pl.Rule, "mcp (")
	var out []hostPattern
	for _, sv := range cp.mcp.Servers {
		if !all && sv.Name != name {
			continue
		}
		if sv.Match.FQDN == "" {
			if !all {
				return nil
			}
			continue
		}
		if hp, err := parseHost(sv.Match.FQDN); err == nil {
			out = append(out, hp)
		}
	}
	return out
}
