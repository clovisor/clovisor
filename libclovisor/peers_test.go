// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

package clovisor

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

func TestRendezvous(t *testing.T) {
	three := []string{"clovisor-0", "clovisor-1", "clovisor-2"}
	two := []string{"clovisor-0", "clovisor-1"}
	counts := map[string]int{}
	moved := 0
	for i := 0; i < 3000; i++ {
		k := fmt.Sprintf("team/agent-%d", i)
		o3 := rendezvous(three, k)
		if rendezvous([]string{"clovisor-2", "clovisor-0", "clovisor-1"}, k) != o3 {
			t.Fatal("the owner depends on the list's order")
		}
		counts[o3]++
		// Removing clovisor-2 moves only its keys.
		if o2 := rendezvous(two, k); o2 != o3 {
			moved++
			if o3 != "clovisor-2" {
				t.Fatalf("%s moved from %s to %s, though %s is still there", k, o3, o2, o3)
			}
		}
	}
	for _, n := range three {
		if counts[n] < 800 {
			t.Errorf("%s owns %d of 3000", n, counts[n])
		}
	}
	if moved != counts["clovisor-2"] {
		t.Errorf("moved %d, clovisor-2 had %d", moved, counts["clovisor-2"])
	}
}

// replica is one Clovisor replica beside the gateway, for the tests: its
// run API, the gateway's ext_proc (served to "Envoy" in plaintext), and
// its peer listener.
type replica struct {
	name   string
	api    *RunAPIServer
	hook   *ExtProcServer
	peers  *Peers
	srv    *PeerServer
	envoy  string // where the test plays Substrate's Envoy
	events chan AuditEvent
}

// replicaPKI is what replicas share: the serving and pod identity CAs,
// and the files each replica uses.
type replicaPKI struct {
	dir                         string
	serving, podid              *testCA
	servingCA, podidCA          string
	serverPair, clientPair, bad string
}

func newReplicaPKI(t *testing.T) *replicaPKI {
	dir := t.TempDir()
	k := &replicaPKI{dir: dir, serving: newTestCA(t, "servicedns"), podid: newTestCA(t, "podidentity")}
	k.servingCA, k.podidCA = filepath.Join(dir, "servicedns-ca.pem"), filepath.Join(dir, "podidentity-ca.pem")
	os.WriteFile(k.servingCA, k.serving.pem, 0o644)
	os.WriteFile(k.podidCA, k.podid.pem, 0o644)
	k.serverPair = pemPair(t, k.serving, dir, "server", []string{"clovisor.clovisor-system.svc"}, nil, x509.ExtKeyUsageServerAuth)
	k.clientPair = pemPair(t, k.podid, dir, "client", nil, []string{ClovisorPeer}, x509.ExtKeyUsageClientAuth)
	k.bad = pemPair(t, k.podid, dir, "other", nil, []string{"spiffe://cluster.local/ns/team/sa/default"}, x509.ExtKeyUsageClientAuth)
	return k
}

func startReplica(t *testing.T, k *replicaPKI, name string, f *fakeControl, addr string, docs ...string) *replica {
	t.Helper()
	r := &replica{name: name, events: make(chan AuditEvent, 256)}
	var err error
	if r.api, err = NewRunAPIServer(filepath.Join(t.TempDir(), "agent.sock"), nil, NewRunRegistry()); err != nil {
		t.Fatal(err)
	}
	r.api.Events = r.events
	r.api.SetPolicy(actorSet(t, docs...))
	go r.api.Serve()
	t.Cleanup(func() { r.api.Close() })
	d, err := DialSubstrate(SubstrateOptions{Addr: addr, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	r.api.EnableActors(d, time.Hour)
	r.hook = NewExtProcServer(r.api, "", r.events)
	r.hook.Gateway, r.hook.Directory = &SubstrateGateway{}, d
	r.peers, err = NewPeers(PeerOptions{Self: name, Service: "clovisor-peers.test", ServerName: "clovisor.clovisor-system.svc",
		ClientCert: k.clientPair, ServerCA: k.servingCA,
		Listen: GatewayTLS{Addr: netip.MustParseAddrPort("127.0.0.1:0"), CertFile: k.serverPair, ClientCA: k.podidCA}})
	if err != nil {
		t.Fatal(err)
	}
	r.hook.Peers = r.peers
	if r.srv, err = ListenPeers(GatewayTLS{Addr: netip.MustParseAddrPort("127.0.0.1:0"), CertFile: k.serverPair, ClientCA: k.podidCA,
		Peers: []string{ClovisorPeer}}, r.hook, nil); err != nil {
		t.Fatal(err)
	}
	go r.srv.Serve()
	t.Cleanup(r.srv.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(g, r.hook)
	go g.Serve(ln)
	t.Cleanup(g.Stop)
	r.envoy = ln.Addr().String()
	return r
}

// linkReplicas gives each replica the others' peer listeners.
func linkReplicas(rs ...*replica) {
	addrs := map[string]string{}
	var names []string
	for _, r := range rs {
		addrs[r.name] = r.srv.ln.Addr().String()
		names = append(names, r.name)
	}
	for _, r := range rs {
		r.peers.addrOf = func(name string, _ uint16) string {
			if a, ok := addrs[name]; ok {
				return a
			}
			return "127.0.0.1:1" // a replica listed, but gone
		}
		r.peers.set(names)
	}
}

// decideAt sends one request, as Substrate's Envoy does, to replica r's
// gateway ext_proc, and returns the status of an immediate answer (0: let
// through) and its message.
func decideAt(t *testing.T, r *replica, actor string, md ...string) (int, string) {
	t.Helper()
	conn, err := grpc.NewClient(r.envoy, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if len(md) > 0 {
		ctx = metadata.AppendToOutgoingContext(ctx, md...)
	}
	st, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req, hh := reqWith(map[string]interface{}{"source.address": "envoy://internal_client_address/", "destination.address": "envoy://mitm_listener/",
		SubstrateActorAttr: actor, SubstrateDialedAttr: "140.82.112.3:443"}, "GET", "github.com", "/", nil)
	hh.EndOfStream = true
	req.Request = &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: hh}
	if err := st.Send(req); err != nil {
		t.Fatal(err)
	}
	resp, err := st.Recv()
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	ir := resp.GetImmediateResponse()
	if ir == nil {
		return 0, ""
	}
	var m map[string]interface{}
	json.Unmarshal(ir.GetBody(), &m)
	msg, _ := m["message"].(string)
	return int(ir.GetStatus().GetCode()), msg
}

// actorOwnedBy finds an Actor name in atespace team that owner owns.
func actorOwnedBy(t *testing.T, names []string, owner string) string {
	for i := 0; i < 1000; i++ {
		n := fmt.Sprintf("a%d", i)
		if rendezvous(names, "team/"+n) == owner {
			return n
		}
	}
	t.Fatalf("no Actor for %s", owner)
	return ""
}

// Replicas (milestone 8.4): a request reaching a replica that does not own
// its Actor is decided by the one that does, in that replica's run.
func TestReplicaForwarding(t *testing.T) {
	k := newReplicaPKI(t)
	f, addr := startFakeControl(t)
	a := startReplica(t, k, "clovisor-0", f, addr, gatewayContentProfile, gatewayCeilings)
	b := startReplica(t, k, "clovisor-1", f, addr, gatewayContentProfile, gatewayCeilings)
	linkReplicas(a, b)
	names := []string{"clovisor-0", "clovisor-1"}
	onB := actorOwnedBy(t, names, "clovisor-1")
	onA := actorOwnedBy(t, names, "clovisor-0")
	f.set(ActorInfo{ActorRef: ActorRef{"team", onB}, UID: "u-b", Template: "researcher", State: "RUNNING"})
	f.set(ActorInfo{ActorRef: ActorRef{"team", onA}, UID: "u-a", Template: "researcher", State: "RUNNING"})

	// Sent to clovisor-0, owned by clovisor-1: decided there.
	if code, msg := decideAt(t, a, spiffeActor("team", onB)); code != 0 {
		t.Fatalf("forwarded request refused: %d %s", code, msg)
	}
	if _, _, ok := b.api.ActorRun("u-b"); !ok {
		t.Error("the owner has no run for its Actor")
	}
	if _, _, ok := a.api.ActorRun("u-b"); ok {
		t.Error("the replica that forwarded started a run of its own")
	}
	if n := a.hook.Forwarded.Load(); n != 1 {
		t.Errorf("clovisor-0 forwarded %d streams, want 1", n)
	}
	// A refusal comes back from the owner, narrated, naming its run.
	if code, msg := decideAt(t, a, spiffeActor("team", onB)); code != 0 {
		t.Fatalf("second request: %d %s", code, msg)
	}
	// Its own Actor, it decides itself.
	if code, _ := decideAt(t, a, spiffeActor("team", onA)); code != 0 {
		t.Error("its own Actor's request refused")
	}
	if _, _, ok := a.api.ActorRun("u-a"); !ok || a.hook.Forwarded.Load() != 2 {
		t.Errorf("own Actor: run %v, forwarded %d", ok, a.hook.Forwarded.Load())
	}

	// A forwarded stream is decided where it lands, never forwarded again,
	// even by a replica that thinks another owns the Actor.
	b.peers.set([]string{"clovisor-0", "clovisor-1"})
	if code, _ := decideAt(t, b, spiffeActor("team", onA), peerForwardedKey, "clovisor-0"); code != 0 {
		t.Error("a stream marked forwarded refused")
	}
	if b.hook.Forwarded.Load() != 0 {
		t.Error("a forwarded stream was forwarded again")
	}

	// An owner that cannot be reached: refused, narrated, not decided here.
	a.peers.set([]string{"clovisor-0", "clovisor-1", "clovisor-9"})
	gone := actorOwnedBy(t, []string{"clovisor-0", "clovisor-1", "clovisor-9"}, "clovisor-9")
	f.set(ActorInfo{ActorRef: ActorRef{"team", gone}, UID: "u-gone", Template: "researcher", State: "RUNNING"})
	if code, msg := decideAt(t, a, spiffeActor("team", gone)); code != 503 || !strings.Contains(msg, "clovisor-9") {
		t.Errorf("owner unreachable: %d %s", code, msg)
	}
	if _, _, ok := a.api.ActorRun("u-gone"); ok {
		t.Error("a request whose owner was unreachable was decided here")
	}
}

// The peer listener takes only replicas, and only forwarded streams.
func TestPeerListener(t *testing.T) {
	k := newReplicaPKI(t)
	f, addr := startFakeControl(t)
	a := startReplica(t, k, "clovisor-0", f, addr, gatewayContentProfile, gatewayCeilings)
	b := startReplica(t, k, "clovisor-1", f, addr, gatewayContentProfile, gatewayCeilings)
	linkReplicas(a, b)
	onB := actorOwnedBy(t, []string{"clovisor-0", "clovisor-1"}, "clovisor-1")
	f.set(ActorInfo{ActorRef: ActorRef{"team", onB}, UID: "u-b", Template: "researcher", State: "RUNNING"})

	// Another workload's certificate: refused at the handshake, and the
	// request with it.
	other, err := NewPeers(PeerOptions{Self: "intruder", Service: "clovisor-peers.test", ServerName: "clovisor.clovisor-system.svc",
		ClientCert: k.bad, ServerCA: k.servingCA})
	if err != nil {
		t.Fatal(err)
	}
	other.addrOf = func(string, uint16) string { return b.srv.ln.Addr().String() }
	fake := NewExtProcServer(a.api, "", nil)
	fake.Gateway, fake.Peers = &SubstrateGateway{}, other
	req, hh := reqWith(map[string]interface{}{SubstrateActorAttr: spiffeActor("team", onB), SubstrateDialedAttr: "140.82.112.3:443"}, "GET", "github.com", "/", nil)
	req.Request = &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: hh}
	if r := fake.ownerUnreachable(req, "clovisor-1", fmt.Errorf("x")); r.GetImmediateResponse() == nil {
		t.Fatal("no refusal")
	}
	conn, err := other.conn("clovisor-1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(context.Background(), peerForwardedKey, "intruder", peerTargetKey, "hook"), 5*time.Second)
	defer cancel()
	if st, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx); err == nil {
		st.Send(req)
		if _, err := st.Recv(); err == nil {
			t.Error("a client certificate that is not a replica's was served")
		}
	}
	// A replica's certificate, but a stream not marked forwarded: refused.
	conn, err = a.peers.conn("clovisor-1")
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	if st, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx2); err == nil {
		st.Send(req)
		if _, err := st.Recv(); err == nil || !strings.Contains(err.Error(), "forward") {
			t.Errorf("an unmarked stream on the peer listener: %v", err)
		}
	}
	if _, _, ok := b.api.ActorRun("u-b"); ok {
		t.Error("a refused peer stream started a run")
	}
}

// Runs of Actors another replica now owns end, once it has said so twice.
func TestEndMovedActors(t *testing.T) {
	dir := t.TempDir()
	api, err := NewRunAPIServer(filepath.Join(dir, "agent.sock"), nil, NewRunRegistry())
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	api.SetPolicy(actorSet(t, gatewayContentProfile, gatewayCeilings))
	f, addr := startFakeControl(t)
	d, _ := DialSubstrate(SubstrateOptions{Addr: addr, Insecure: true})
	api.EnableActors(d, time.Hour)
	stay := ActorInfo{ActorRef: ActorRef{"team", "stay"}, UID: "u-stay", Template: "researcher", State: "RUNNING"}
	move := ActorInfo{ActorRef: ActorRef{"team", "move"}, UID: "u-move", Template: "researcher", State: "RUNNING"}
	f.set(stay)
	f.set(move)
	api.RunForActor(stay)
	api.RunForActor(move)
	owner := func(a ActorRef) string {
		if a.Name == "move" {
			return "clovisor-1"
		}
		return "clovisor-0"
	}
	strikes := map[string]bool{}
	api.EndMovedActors(owner, "clovisor-0", strikes)
	if _, _, ok := api.ActorRun("u-move"); !ok {
		t.Fatal("ended on the first sighting")
	}
	api.EndMovedActors(owner, "clovisor-0", strikes)
	if _, _, ok := api.ActorRun("u-move"); ok {
		t.Error("not ended on the second")
	}
	if _, _, ok := api.ActorRun("u-stay"); !ok {
		t.Error("an Actor still owned here was ended")
	}
	// One sighting, then owned here again: kept.
	f.set(ActorInfo{ActorRef: ActorRef{"team", "flap"}, UID: "u-flap", Template: "researcher", State: "RUNNING"})
	api.RunForActor(ActorInfo{ActorRef: ActorRef{"team", "flap"}, UID: "u-flap", Template: "researcher", State: "RUNNING"})
	n := 0
	flap := func(a ActorRef) string {
		if a.Name == "flap" && n == 0 {
			return "clovisor-1"
		}
		return "clovisor-0"
	}
	api.EndMovedActors(flap, "clovisor-0", strikes)
	n++
	api.EndMovedActors(flap, "clovisor-0", strikes)
	api.EndMovedActors(flap, "clovisor-0", strikes)
	if _, _, ok := api.ActorRun("u-flap"); !ok {
		t.Error("a moment's disagreement ended a run")
	}
}

// The relay and the sandbox audit with replicas: a relay request, and a
// sandbox's events, reaching a replica that does not own the Actor go to
// the one that does, into its run.
func TestReplicaRelayAndSandbox(t *testing.T) {
	k := newReplicaPKI(t)
	keyFile := filepath.Join(k.dir, "relay.key")
	os.WriteFile(keyFile, []byte(strings.Repeat("r", 40)), 0o600)
	f, addr := startFakeControl(t)
	const relayHost = "clovisor.clovisor-system.svc.cluster.local"
	type extra struct {
		rx      *ExtProcServer
		rxEnvoy string
		sb      *SandboxReceiver
	}
	reps := map[string]*replica{}
	ex := map[string]*extra{}
	for _, name := range []string{"clovisor-0", "clovisor-1"} {
		r := startReplica(t, k, name, f, addr, relayProfile, relayCeiling)
		relay, err := NewRelay(relayHost, 80, []string{"llm.example", "http://mock.ns.svc.cluster.local"}, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		e := &extra{rx: NewExtProcServer(r.api, "", r.events)}
		r.hook.Relay, e.rx.Relayed, e.rx.Peers = relay, relay, r.peers
		// The peer listener serves both ext_procs.
		r.srv.Close()
		if r.srv, err = ListenPeers(GatewayTLS{Addr: netip.MustParseAddrPort("127.0.0.1:0"), CertFile: k.serverPair, ClientCA: k.podidCA,
			Peers: []string{ClovisorPeer}}, r.hook, e.rx); err != nil {
			t.Fatal(err)
		}
		go r.srv.Serve()
		t.Cleanup(r.srv.Close)
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		g := grpc.NewServer()
		extprocv3.RegisterExternalProcessorServer(g, e.rx)
		go g.Serve(ln)
		t.Cleanup(g.Stop)
		e.rxEnvoy = ln.Addr().String()
		d, _ := DialSubstrate(SubstrateOptions{Addr: addr, Insecure: true})
		e.sb = NewSandboxReceiver(r.api, d, r.events)
		e.sb.Peers = r.peers
		if err := e.sb.Listen(GatewayTLS{Addr: netip.MustParseAddrPort("127.0.0.1:0"), CertFile: k.serverPair, ClientCA: k.podidCA,
			Peers: []string{SandboxSinkPeer, ClovisorPeer}}); err != nil {
			t.Fatal(err)
		}
		go e.sb.Serve()
		t.Cleanup(e.sb.Close)
		reps[name], ex[name] = r, e
	}
	a, b := reps["clovisor-0"], reps["clovisor-1"]
	linkReplicas(a, b)
	for _, r := range []*replica{a, b} {
		peerAddr := r.peers.addrOf
		r.peers.addrOf = func(name string, port uint16) string {
			if port == 9444 {
				return ex[name].sb.ln.Addr().String()
			}
			return peerAddr(name, port)
		}
	}
	onB := actorOwnedBy(t, []string{"clovisor-0", "clovisor-1"}, "clovisor-1")
	f.set(ActorInfo{ActorRef: ActorRef{"team", onB}, UID: "11111111-2222-3333-4444-555555555555", Template: "agent", State: "RUNNING"})

	// Substrate's gateway sends the request to the relay to clovisor-0;
	// clovisor-1, the owner, signs it.
	stream := func(envoy string, attrs map[string]interface{}, path string, h map[string]string) *extprocv3.ProcessingResponse {
		t.Helper()
		conn, _ := grpc.NewClient(envoy, grpc.WithTransportCredentials(insecure.NewCredentials()))
		defer conn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx)
		if err != nil {
			t.Fatal(err)
		}
		req, hh := reqWith(attrs, "POST", relayHost, path, h)
		hh.EndOfStream = true
		req.Request = &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: hh}
		st.Send(req)
		resp, err := st.Recv()
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := stream(a.envoy, map[string]interface{}{"source.address": "envoy://internal_client_address/",
		SubstrateActorAttr: spiffeActor("team", onB), SubstrateDialedAttr: "10.96.0.10:80"}, "/mock.ns.svc.cluster.local/v1/x", nil)
	tok := set(resp.GetRequestHeaders().GetResponse().GetHeaderMutation())[RelayHeader]
	if relayTokenOwner(tok) != "clovisor-1" {
		t.Fatalf("token %q: not signed by the owner", tok)
	}
	// The relay's Service sends it to clovisor-0's relay; clovisor-1 decides.
	resp = stream(ex["clovisor-0"].rxEnvoy, map[string]interface{}{"source.address": "10.244.0.24:4000"},
		"/mock.ns.svc.cluster.local/v1/x", map[string]string{RelayHeader: tok})
	if ir := resp.GetImmediateResponse(); ir != nil {
		t.Fatalf("relay request refused: %s", ir.GetBody())
	}
	if s := set(resp.GetRequestHeaders().GetResponse().GetHeaderMutation()); s[":authority"] != "mock.ns.svc.cluster.local" {
		t.Errorf("routing from the owner: %v", s)
	}
	if ex["clovisor-0"].rx.Forwarded.Load() != 1 {
		t.Error("the relay request was not forwarded to its owner")
	}
	if _, _, ok := a.api.ActorRun("11111111-2222-3333-4444-555555555555"); ok {
		t.Error("clovisor-0 started a run for clovisor-1's Actor")
	}

	// A sink posts the Actor's sandbox events to clovisor-0: they reach
	// clovisor-1's run.
	evs := []SandboxEvent{{ActorUID: "11111111-2222-3333-4444-555555555555", Time: time.Now(), Kind: "exec", PID: 7, Binary: "/bin/sh"}}
	kept := ex["clovisor-0"].sb.forwardOthers(context.Background(), "node-1", evs)
	if len(kept) != 0 || ex["clovisor-0"].sb.Forwarded.Load() != 1 {
		t.Fatalf("kept %d, forwarded %d", len(kept), ex["clovisor-0"].sb.Forwarded.Load())
	}
	_, cg, _ := b.api.ActorRun("11111111-2222-3333-4444-555555555555")
	found := false
	for len(b.events) > 0 {
		if ev := <-b.events; ev.Type == EventExec && ev.RunCgroupID == cg {
			found = true
		}
	}
	if !found {
		t.Error("the owner did not record the forwarded sandbox event")
	}
}
