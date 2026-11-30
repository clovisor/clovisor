// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

package clovisor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

// Replicas (milestone 8.4). Beside Substrate's gateway, Clovisor runs as a
// StatefulSet: each Actor is owned by one replica, picked by rendezvous
// hashing of its atespace and name over the replicas, and that replica
// holds its run: grants, counters, held asks and timeline. Substrate's
// gateway, the relay's Service and the sandbox sinks reach any replica;
// one that gets another's Actor forwards the request's ext_proc stream,
// or the sandbox events, to the owner, over mTLS. A forwarded stream is
// never forwarded again: replicas that briefly disagree about the owners
// decide locally rather than loop.
const (
	// peerForwardedKey marks a forwarded ext_proc stream (gRPC metadata)
	// or sandbox batch (HTTP header), naming the replica that forwarded it.
	peerForwardedKey = "x-clovisor-forwarded"
	// peerTargetKey says which of the owner's ext_procs a stream is for.
	peerTargetKey = "x-clovisor-peer-target"
	// PeerRefresh is how often the replicas are listed.
	PeerRefresh = 5 * time.Second
	// DefaultPeerPort is the peer listener's port.
	DefaultPeerPort = 9445
)

// PeerOptions configures the replicas.
type PeerOptions struct {
	// Self is this replica's name: its pod's, as the headless Service
	// lists it (clovisor-0). Default: the host name.
	Self string
	// Service is the headless Service whose SRV records (port "peer")
	// list the ready replicas, e.g. clovisor-peers.clovisor-system.svc.cluster.local.
	// "": one replica, no forwarding.
	Service string
	// Listen is where peers reach this replica's ext_procs.
	Listen GatewayTLS
	// ServerName is the name in every replica's serving certificate
	// (the clovisor Service's), which a forwarding replica verifies.
	ServerName string
	// ClientCert and ClientKey are this replica's client certificate;
	// ServerCA verifies the replicas' serving certificates.
	ClientCert, ClientKey, ServerCA string
	// SandboxPort is where replicas take sandbox events (forwarded too).
	SandboxPort uint16
}

// Peers is this replica's view of the others.
type Peers struct {
	o      PeerOptions
	lookup func(ctx context.Context) ([]string, error)

	mu       sync.Mutex
	names    []string // the ready replicas, sorted, self included
	listed   time.Time
	conns    map[string]*grpc.ClientConn
	client   *http.Client
	tlsFiles *peerClientFiles
	// addrOf, if set, gives a replica's address in place of its DNS name
	// (tests).
	addrOf func(name string, port uint16) string
}

// NewPeers makes the replica set for o; nil if o.Service is "".
func NewPeers(o PeerOptions) (*Peers, error) {
	if o.Service == "" {
		return nil, nil
	}
	if o.Self == "" {
		h, err := os.Hostname()
		if err != nil {
			return nil, err
		}
		o.Self = h
	}
	if o.Self == "" || strings.Contains(o.Self, ".") {
		return nil, fmt.Errorf("replica name %q: a pod name, with no dots", o.Self)
	}
	if o.ServerName == "" || o.ClientCert == "" || o.ServerCA == "" {
		return nil, errors.New("replicas need the peers' server name, a client certificate and the CA of their serving certificates")
	}
	if o.ClientKey == "" {
		o.ClientKey = o.ClientCert
	}
	p := &Peers{o: o, conns: map[string]*grpc.ClientConn{}, names: []string{o.Self},
		tlsFiles: &peerClientFiles{cert: o.ClientCert, key: o.ClientKey, ca: o.ServerCA}}
	p.lookup = p.lookupSRV
	if err := p.tlsFiles.load(); err != nil {
		return nil, fmt.Errorf("replicas: %w", err)
	}
	hc := p.tlsConfig()
	hc.NextProtos = []string{"http/1.1"} // the sandbox listener's batches; gRPC's connections negotiate h2
	p.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: hc}}
	return p, nil
}

// Self is this replica's name.
func (p *Peers) Self() string { return p.o.Self }

func (p *Peers) lookupSRV(ctx context.Context) ([]string, error) {
	_, srvs, err := net.DefaultResolver.LookupSRV(ctx, "peer", "tcp", p.o.Service)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, s := range srvs {
		if n, _, _ := strings.Cut(s.Target, "."); n != "" {
			names = append(names, n)
		}
	}
	return names, nil
}

// Run lists the replicas every PeerRefresh until ctx is done.
func (p *Peers) Run(ctx context.Context) {
	p.refresh(ctx)
	t := time.NewTicker(PeerRefresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.refresh(ctx)
		}
	}
}

func (p *Peers) refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	names, err := p.lookup(ctx)
	if err != nil {
		// Keep the last list: a lookup that fails is not a replica gone.
		log.Printf("replicas: listing %s: %v; keeping %v", p.o.Service, err, p.Names())
		return
	}
	p.set(names)
}

// set replaces the list; this replica is always in it.
func (p *Peers) set(names []string) {
	seen := map[string]bool{p.o.Self: true}
	out := []string{p.o.Self}
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	p.mu.Lock()
	changed := strings.Join(out, ",") != strings.Join(p.names, ",")
	p.names, p.listed = out, time.Now()
	p.mu.Unlock()
	if changed {
		log.Printf("replicas: %s (this is %s)", strings.Join(out, ", "), p.o.Self)
	}
}

// Names is the replicas as last listed.
func (p *Peers) Names() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.names...)
}

// Owner is the replica that owns key (an Actor's atespace/name):
// rendezvous hashing, so a replica coming or going moves only its share.
func (p *Peers) Owner(key string) string {
	return rendezvous(p.Names(), key)
}

func rendezvous(names []string, key string) string {
	best, bestH := "", uint64(0)
	for _, n := range names {
		h := fnv.New64a()
		h.Write([]byte(n))
		h.Write([]byte{0})
		h.Write([]byte(key))
		if v := mix64(h.Sum64()); best == "" || v > bestH {
			best, bestH = n, v
		}
	}
	return best
}

// mix64 is splitmix64's finalizer: FNV alone spreads the maximum poorly
// across names that differ only at the end (clovisor-0, clovisor-1).
func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

func (p *Peers) host(name string) string { return name + "." + p.o.Service }

func (p *Peers) address(name string, port uint16) string {
	if p.addrOf != nil {
		return p.addrOf(name, port)
	}
	return net.JoinHostPort(p.host(name), strconv.Itoa(int(port)))
}

// conn is a gRPC connection to replica name's peer listener.
func (p *Peers) conn(name string) (*grpc.ClientConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.conns[name]; ok {
		return c, nil
	}
	port := p.o.Listen.Addr.Port()
	if port == 0 {
		port = DefaultPeerPort
	}
	c, err := grpc.NewClient(p.address(name, port),
		grpc.WithTransportCredentials(credentials.NewTLS(p.tlsConfig())))
	if err != nil {
		return nil, err
	}
	p.conns[name] = c
	return c, nil
}

// tlsConfig verifies a replica's serving certificate, and presents this
// replica's client certificate, both read again as they rotate.
func (p *Peers) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: p.o.ServerName,
		NextProtos: []string{"h2"},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c, _ := p.tlsFiles.current()
			return c, nil
		},
		// Verified against the current CA file, not one read at start.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, roots := p.tlsFiles.current()
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the replica sent no certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: p.o.ServerName})
			return err
		},
	}
}

// Close drops the connections to the other replicas.
func (p *Peers) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = map[string]*grpc.ClientConn{}
}

// forwardedFrom is the replica that forwarded this stream, or "".
func forwardedFrom(ctx context.Context) string {
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get(peerForwardedKey); len(v) > 0 {
		return v[0]
	}
	return ""
}

// peerClientFiles holds the client certificate and the servers' CA,
// read again when their files change.
type peerClientFiles struct {
	cert, key, ca string

	mu      sync.Mutex
	c       *tls.Certificate
	roots   *x509.CertPool
	stamp   [3]time.Time
	checked time.Time
}

func (f *peerClientFiles) load() error {
	var stamp [3]time.Time
	for i, path := range []string{f.cert, f.key, f.ca} {
		st, err := os.Stat(path)
		if err != nil {
			return err
		}
		stamp[i] = st.ModTime()
	}
	if f.c != nil && stamp == f.stamp {
		return nil
	}
	c, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		return fmt.Errorf("client certificate: %w", err)
	}
	pem, err := os.ReadFile(f.ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("%s holds no certificates", f.ca)
	}
	f.c, f.roots, f.stamp = &c, roots, stamp
	return nil
}

func (f *peerClientFiles) current() (*tls.Certificate, *x509.CertPool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.checked) > 5*time.Second {
		f.checked = time.Now()
		if err := f.load(); err != nil {
			log.Printf("replicas: reloading %s: %v; keeping the last", f.cert, err)
		}
	}
	return f.c, f.roots
}

// postSandbox sends sandbox events to replica name's sandbox listener.
func (p *Peers) postSandbox(ctx context.Context, name string, b sandboxBatch) error {
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	port := p.o.SandboxPort
	if port == 0 {
		port = 9444
	}
	u := "https://" + p.address(name, port) + SandboxEventsPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(peerForwardedKey, p.o.Self)
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

// ClovisorPeer is the SPIFFE ID of Clovisor's replicas, the clovisor
// ServiceAccount's: what a replica admits on its peer listener.
const ClovisorPeer = "spiffe://cluster.local/ns/clovisor-system/sa/clovisor"

func peerID(o PeerOptions) string {
	if len(o.Listen.Peers) > 0 {
		return o.Listen.Peers[0]
	}
	return ClovisorPeer
}

// startPeers makes this replica one of several: the peer listener, which
// takes streams and events other replicas forward, and forwarding from
// the gateway's ext_proc, the relay's and the sandbox receiver.
func startPeers(opts *NodeAgentOptions, hook, relay *ExtProcServer, sandbox *SandboxReceiver) (*Peers, *PeerServer, error) {
	po := opts.Peers
	if !po.Listen.Addr.IsValid() {
		return nil, nil, errors.New("replicas need the peer listener (-peer-listen)")
	}
	if po.Listen.CertFile == "" {
		po.Listen.CertFile, po.Listen.KeyFile = opts.Gateway.CertFile, opts.Gateway.KeyFile
	}
	if po.Listen.ClientCA == "" {
		po.Listen.ClientCA = opts.Gateway.ClientCA
	}
	if len(po.Listen.Peers) == 0 {
		po.Listen.Peers = []string{ClovisorPeer}
	}
	if po.ClientCert == "" {
		po.ClientCert, po.ClientKey = opts.Substrate.CertFile, opts.Substrate.KeyFile
	}
	if po.ServerCA == "" {
		po.ServerCA = opts.Substrate.CAFile
	}
	if po.SandboxPort == 0 {
		po.SandboxPort = opts.Sandbox.Addr.Port()
	}
	p, err := NewPeers(po)
	if err != nil {
		return nil, nil, err
	}
	hook.Peers = p
	if relay != nil {
		relay.Peers = p
	}
	if sandbox != nil {
		sandbox.Peers = p
	}
	srv, err := ListenPeers(po.Listen, hook, relay)
	if err != nil {
		return nil, nil, err
	}
	fmt.Printf("replicas: this is %s, of those %s lists; peer listener on %s (TLS; clients %v)\n",
		p.Self(), po.Service, po.Listen.Addr, po.Listen.Peers)
	return p, srv, nil
}
