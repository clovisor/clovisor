// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

package clovisor

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/clovisor/clovisor/libclovisor/policy"
)

// The relay (milestone 8.1): beside Substrate's egress gateway, which
// sends Clovisor request headers only, an Actor's model and MCP calls can
// go to an Envoy in Clovisor's pod instead, named by the agent's base URL
// (http://<relay>/<upstream host>/<path>). The gateway's hook verifies the
// Actor as for any request, and signs its run into the request; the
// relay's ext_proc takes the run from that signature alone, and decides
// the request as explicit mode does on a node, bodies, responses and
// held asks included, against the upstream the path names. The relay
// then calls the upstream itself. Only the hosts it is configured with
// are relayed.
const (
	// RelayHeader carries the run the hook signed (relayToken).
	RelayHeader = "x-clovisor-relay"
	// relaySchemeHeader picks the relay's upstream cluster: set by its
	// ext_proc on what it allows, removed before the upstream sees it.
	relaySchemeHeader = "x-clovisor-relay-scheme"
	// RelayTokenMaxAge bounds how old a signature the relay accepts. The
	// hook signs as it answers, and the gateway sends the request on at
	// once: the age is the trip from the gateway to the relay.
	RelayTokenMaxAge = 30 * time.Second
	// DefaultRelayPort is the port Actors dial: the relay Service's.
	DefaultRelayPort = 80
)

// RelayUpstream is a host the relay calls, and how.
type RelayUpstream struct {
	Host string
	Port uint16
	TLS  bool
}

// Authority is the upstream's Host as the relay sends it.
func (u RelayUpstream) Authority() string {
	if (u.TLS && u.Port == 443) || (!u.TLS && u.Port == 80) {
		return u.Host
	}
	return net.JoinHostPort(u.Host, strconv.Itoa(int(u.Port)))
}

func (u RelayUpstream) String() string {
	if u.TLS {
		return "https://" + net.JoinHostPort(u.Host, strconv.Itoa(int(u.Port)))
	}
	return "http://" + net.JoinHostPort(u.Host, strconv.Itoa(int(u.Port)))
}

// ParseRelayUpstream reads "host" or "https://host[:port]" (TLS, 443 by
// default), or "http://host[:port]" (cleartext, 80 by default; for
// upstreams in the cluster).
func ParseRelayUpstream(s string) (RelayUpstream, error) {
	u := RelayUpstream{TLS: true, Port: 443}
	rest := s
	switch {
	case strings.HasPrefix(s, "https://"):
		rest = strings.TrimPrefix(s, "https://")
	case strings.HasPrefix(s, "http://"):
		rest, u.TLS, u.Port = strings.TrimPrefix(s, "http://"), false, 80
	case strings.Contains(s, "://"):
		return u, fmt.Errorf("relay upstream %q: the scheme must be http or https", s)
	}
	rest = strings.TrimSuffix(rest, "/")
	if strings.ContainsAny(rest, "/?#@") {
		return u, fmt.Errorf("relay upstream %q: a host and port only, no path", s)
	}
	host, port, err := splitAuthority(rest, u.Port)
	if err != nil || host == "" {
		return u, fmt.Errorf("relay upstream %q: %v", s, err)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return u, fmt.Errorf("relay upstream %q: a name, not an address", s)
	}
	u.Host, u.Port = policy.NormalizeHost(host), port
	return u, nil
}

// Relay is the relay's configuration and signing key, shared by the
// gateway's hook, which signs, and the relay's ext_proc, which verifies.
type Relay struct {
	// Host and Port are what Actors dial: the relay Service's name, as
	// Substrate's gateway resolved it, and its port.
	Host string
	Port uint16
	// Upstreams are the hosts relayed, by the name in the path.
	Upstreams map[string]RelayUpstream

	key []byte
	now func() time.Time
}

// NewRelay makes the relay for host:port, relaying upstreams. keyFile
// holds the signing key (at least 32 bytes), shared by every replica; if
// "", a key is made for this process alone.
func NewRelay(host string, port uint16, upstreams []string, keyFile string) (*Relay, error) {
	if host == "" {
		return nil, errors.New("the relay needs the name Actors reach it by")
	}
	if port == 0 {
		port = DefaultRelayPort
	}
	r := &Relay{Host: policy.NormalizeHost(host), Port: port, Upstreams: map[string]RelayUpstream{}, now: time.Now}
	for _, s := range upstreams {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		u, err := ParseRelayUpstream(s)
		if err != nil {
			return nil, err
		}
		if _, dup := r.Upstreams[u.Host]; dup {
			return nil, fmt.Errorf("relay upstream %s is listed twice", u.Host)
		}
		r.Upstreams[u.Host] = u
	}
	if len(r.Upstreams) == 0 {
		return nil, errors.New("the relay needs at least one upstream")
	}
	if keyFile != "" {
		k, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("relay key: %w", err)
		}
		if k = []byte(strings.TrimSpace(string(k))); len(k) < 32 {
			return nil, fmt.Errorf("relay key %s: %d bytes; it needs at least 32", keyFile, len(k))
		}
		r.key = k
	} else {
		r.key = make([]byte, 32)
		if _, err := rand.Read(r.key); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// UpstreamList is the relayed upstreams, sorted, for messages.
func (r *Relay) UpstreamList() []string {
	var l []string
	for _, u := range r.Upstreams {
		l = append(l, u.String())
	}
	sort.Strings(l)
	return l
}

// isRelay reports whether a request the gateway is about to send goes
// to the relay: the name Substrate's gateway dials, and the port the
// Actor dialed.
func (r *Relay) isRelay(host string, port uint16) bool {
	return r != nil && policy.NormalizeHost(host) == r.Host && port == r.Port
}

// The token: v1.<run cgroup id, hex>.<run id>.<unix seconds>.<owner>.<signature>,
// the signature an HMAC-SHA256 over those and the request's method,
// authority and path, so it is good for the one request it was made for.
// The owner is the replica holding the run (milestone 8.4), "-" with one.
func (r *Relay) mac(runCg uint64, runID string, ts int64, owner, method, authority, path string) string {
	m := hmac.New(sha256.New, r.key)
	fmt.Fprintf(m, "clovisor-relay v1\n%x\n%s\n%d\n%s\n%s\n%s\n%s", runCg, runID, ts, owner, method, strings.ToLower(authority), path)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (r *Relay) sign(runCg uint64, runID, owner, method, authority, path string) string {
	if owner == "" {
		owner = "-"
	}
	ts := r.now().Unix()
	return fmt.Sprintf("v1.%x.%s.%d.%s.%s", runCg, runID, ts, owner, r.mac(runCg, runID, ts, owner, method, authority, path))
}

// verify returns the run a token names, if it was made for this request.
func (r *Relay) verify(token, method, authority, path string) (runCg uint64, runID string, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 6 || parts[0] != "v1" {
		return 0, "", errors.New("no relay token")
	}
	runCg, err1 := strconv.ParseUint(parts[1], 16, 64)
	ts, err2 := strconv.ParseInt(parts[3], 10, 64)
	if err1 != nil || err2 != nil || parts[2] == "" {
		return 0, "", errors.New("a malformed relay token")
	}
	want := r.mac(runCg, parts[2], ts, parts[4], method, authority, path)
	if !hmac.Equal([]byte(want), []byte(parts[5])) {
		return 0, "", errors.New("a relay token not signed for this request")
	}
	age := r.now().Sub(time.Unix(ts, 0))
	if age > RelayTokenMaxAge || age < -5*time.Second {
		return 0, "", fmt.Errorf("a relay token %s old", age.Round(time.Second))
	}
	return runCg, parts[2], nil
}

// target splits a relay path, /<host>/<rest>, into the upstream and the
// path it is sent; ok is false if host is not relayed.
func (r *Relay) target(path string) (u RelayUpstream, rest, host string, ok bool) {
	p := strings.TrimPrefix(path, "/")
	host, rest, _ = strings.Cut(p, "/")
	rest = "/" + rest
	if i := strings.IndexByte(host, '?'); i >= 0 {
		host, rest = host[:i], "/"+host[i:]
	}
	host = policy.NormalizeHost(host)
	u, ok = r.Upstreams[host]
	return u, rest, host, ok
}

// relayPass is the hook's answer for a request to the relay, from an
// Actor whose run is known: the request goes on unread, with the run
// signed into it and every x-clovisor- header the Actor sent removed.
// The relay decides and records it.
func (s *ExtProcServer) relayPass(hm *corev3.HeaderMap, runCg uint64, runID, method, authority, path string) *extprocv3.ProcessingResponse {
	var remove []string
	for _, kv := range hm.GetHeaders() {
		if k := strings.ToLower(kv.GetKey()); strings.HasPrefix(k, "x-clovisor-") && k != RelayHeader {
			remove = append(remove, k)
		}
	}
	set := []*corev3.HeaderValueOption{{
		Header:       &corev3.HeaderValue{Key: RelayHeader, RawValue: []byte(s.Relay.sign(runCg, runID, s.peerSelf(), method, authority, path))},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{
		RequestHeaders: &extprocv3.HeadersResponse{Response: &extprocv3.CommonResponse{
			HeaderMutation: &extprocv3.HeaderMutation{SetHeaders: set, RemoveHeaders: remove},
		}},
	}}
}

// relayRoute is what the relay's ext_proc adds to a request it allows:
// the upstream's authority and the path without the host, and the
// cluster to send it on. Envoy routes it again.
func relayRoute(u RelayUpstream, path string) *extprocv3.HeaderMutation {
	scheme := "http"
	if u.TLS {
		scheme = "https"
	}
	set := func(k, v string) *corev3.HeaderValueOption {
		return &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: k, RawValue: []byte(v)},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD}
	}
	return &extprocv3.HeaderMutation{
		SetHeaders:    []*corev3.HeaderValueOption{set(":authority", u.Authority()), set(":path", path), set(relaySchemeHeader, scheme)},
		RemoveHeaders: []string{RelayHeader},
	}
}

// mergeMutation adds m to resp's request-headers mutation.
func mergeMutation(resp *extprocv3.ProcessingResponse, m *extprocv3.HeaderMutation) {
	rh := resp.GetRequestHeaders()
	if rh == nil || m == nil {
		return
	}
	if rh.Response == nil {
		rh.Response = &extprocv3.CommonResponse{}
	}
	cr := rh.Response
	if cr.HeaderMutation == nil {
		cr.HeaderMutation = &extprocv3.HeaderMutation{}
	}
	cr.HeaderMutation.SetHeaders = append(cr.HeaderMutation.SetHeaders, m.SetHeaders...)
	cr.HeaderMutation.RemoveHeaders = append(cr.HeaderMutation.RemoveHeaders, m.RemoveHeaders...)
	cr.ClearRouteCache = true
}

// RelayEnvoyConfig is what the relay's Envoy bootstrap needs.
type RelayEnvoyConfig struct {
	// Listen is where the gateway reaches the relay: the Service's
	// target port.
	Listen netip.AddrPort
	// ExtProcSocket is the relay's ext_proc, AdminSocket Envoy's admin
	// interface: unix sockets, in the directory the pod's containers share.
	ExtProcSocket, AdminSocket string
	// UpstreamCA verifies TLS upstreams, as Envoy sees the file system.
	UpstreamCA string
	// Upstreams are the hosts relayed: Envoy routes to these authorities
	// alone, each on its own scheme, whatever ext_proc sets.
	Upstreams []RelayUpstream
}

// RelayBootstrap renders the relay's static Envoy bootstrap: one plain
// HTTP listener, ext_proc deciding each request as on a node (bodies,
// responses and held asks), and the dynamic forward proxy to the upstream
// ext_proc routed it to, for the configured upstreams only.
func RelayBootstrap(c RelayEnvoyConfig) ([]byte, error) {
	if !c.Listen.IsValid() || c.ExtProcSocket == "" || c.AdminSocket == "" || c.UpstreamCA == "" || len(c.Upstreams) == 0 {
		return nil, fmt.Errorf("the relay's Envoy needs a listen address, an ext_proc socket, an admin socket, an upstream CA and upstreams")
	}
	dns := obj{"name": "relay_dns", "dns_lookup_family": "V4_PREFERRED"}
	extproc := obj{"name": "envoy.filters.http.ext_proc", "typed_config": typed(
		"type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor", obj{
			"grpc_service":       obj{"envoy_grpc": obj{"cluster_name": "ext_proc"}, "timeout": "2s"},
			"failure_mode_allow": false,
			// To check a large body, or hold a request for a person's
			// decision (5.1, 5.5), as on a node.
			"max_message_timeout": "300s",
			"allow_mode_override": true,
			"request_attributes":  arr{"source.address", "source.port"},
			"processing_mode": obj{
				"request_header_mode":  "SEND",
				"response_header_mode": "SKIP",
				"request_body_mode":    "NONE",
				"response_body_mode":   "NONE",
			},
			// ext_proc sets the upstream's :authority and the path
			// without the relay's prefix.
			"mutation_rules": obj{"allow_all_routing": true},
		})}
	route := func(scheme, cluster string) obj {
		return obj{
			"match": obj{"prefix": "/", "headers": arr{obj{"name": relaySchemeHeader, "string_match": obj{"exact": scheme}}}},
			// Streams and held requests last as long as they last.
			"route": obj{"cluster": cluster, "timeout": "0s"},
		}
	}
	ups := append([]RelayUpstream(nil), c.Upstreams...)
	sort.Slice(ups, func(i, j int) bool { return ups[i].Authority() < ups[j].Authority() })
	vhosts := arr{}
	for _, u := range ups {
		r := route("http", "relay_plain")
		if u.TLS {
			r = route("https", "relay_tls")
		}
		vhosts = append(vhosts, obj{"name": u.String(), "domains": arr{u.Authority()}, "routes": arr{r}})
	}
	strip := append(append(arr{}, strSlice(ownHeaders)...), RelayHeader, relaySchemeHeader, "proxy-authorization", "x-forwarded-client-cert")
	hcm := typed("type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager", obj{
		"stat_prefix": "relay",
		"codec_type":  "AUTO",
		"route_config": obj{
			// The signature, the routing header and Clovisor's own
			// annotations stop here.
			"request_headers_to_remove": strip,
			// A virtual host per upstream, by the authority ext_proc sets:
			// the dynamic forward proxy dials whatever authority a request
			// has, so Envoy itself routes to the configured upstreams only,
			// each on its own scheme. Until ext_proc has routed a request,
			// no route matches it; another authority gets Envoy's 404.
			"virtual_hosts": vhosts,
		},
		"http_filters": arr{extproc,
			obj{"name": "envoy.filters.http.dynamic_forward_proxy", "typed_config": typed(
				"type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig", obj{"dns_cache_config": dns})},
			obj{"name": "envoy.filters.http.router", "typed_config": typed(
				"type.googleapis.com/envoy.extensions.filters.http.router.v3.Router", obj{})},
		},
	})
	dfpCluster := func(name string) obj {
		return obj{
			"name":      name,
			"lb_policy": "CLUSTER_PROVIDED",
			"cluster_type": obj{"name": "envoy.clusters.dynamic_forward_proxy", "typed_config": typed(
				"type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig", obj{"dns_cache_config": dns})},
		}
	}
	tlsCluster := dfpCluster("relay_tls")
	tlsCluster["typed_extension_protocol_options"] = obj{
		"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": typed(
			"type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions", obj{
				"upstream_http_protocol_options": obj{"auto_sni": true, "auto_san_validation": true},
				// As dfp_tls on a node (5.1).
				"auto_config": obj{"http2_protocol_options": obj{"max_inbound_window_update_frames_per_data_frame_sent": 100}},
			}),
	}
	tlsCluster["transport_socket"] = obj{"name": "envoy.transport_sockets.tls", "typed_config": typed(
		"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext", obj{
			"common_tls_context": obj{"validation_context": obj{"trusted_ca": obj{"filename": c.UpstreamCA}}},
		})}
	boot := obj{
		"admin": obj{"address": obj{"pipe": obj{"path": c.AdminSocket, "mode": 0o600}}},
		"static_resources": obj{
			"listeners": arr{obj{
				"name": "relay",
				"address": obj{"socket_address": obj{
					"address": c.Listen.Addr().String(), "port_value": c.Listen.Port()}},
				"filter_chains": arr{obj{"filters": arr{obj{"name": "envoy.filters.network.http_connection_manager", "typed_config": hcm}}}},
			}},
			"clusters": arr{tlsCluster, dfpCluster("relay_plain"), obj{
				"name":             "ext_proc",
				"type":             "STATIC",
				"circuit_breakers": obj{"thresholds": arr{obj{"max_requests": 1000000, "max_pending_requests": 1000000}}},
				"typed_extension_protocol_options": obj{
					"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": typed(
						"type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
						obj{"explicit_http_config": obj{"http2_protocol_options": obj{}}}),
				},
				"load_assignment": obj{
					"cluster_name": "ext_proc",
					"endpoints": arr{obj{"lb_endpoints": arr{obj{"endpoint": obj{
						"address": obj{"pipe": obj{"path": c.ExtProcSocket}}}}}}},
				},
			}},
		},
	}
	return json.MarshalIndent(boot, "", "  ")
}

// RelayOptions configures the relay beside Substrate's gateway.
type RelayOptions struct {
	// Listen is where the relay's Envoy listens (the Service's target
	// port); invalid: no relay.
	Listen netip.AddrPort
	// Host and Port are what Actors dial: the relay Service's name and
	// port (DefaultRelayPort if 0).
	Host string
	Port uint16
	// Upstreams are the hosts relayed (ParseRelayUpstream).
	Upstreams []string
	// KeyFile is the signing key shared by replicas; "": one per process.
	KeyFile string
	// UpstreamCA verifies TLS upstreams, as the relay's Envoy sees the
	// file system; DefaultRelayUpstreamCA if "".
	UpstreamCA string
}

// DefaultRelayUpstreamCA is the system trust store in Envoy's image.
const DefaultRelayUpstreamCA = "/etc/ssl/certs/ca-certificates.crt"

// startRelay makes the relay: the hook (gw) signs requests to it, and
// the relay's own ext_proc, returned, serves its Envoy, whose bootstrap
// is written to the relay directory for the Envoy container to start.
func startRelay(opts *NodeAgentOptions, api *RunAPIServer, gw *ExtProcServer, events chan AuditEvent) (*ExtProcServer, error) {
	ro := opts.Relay
	r, err := NewRelay(ro.Host, ro.Port, ro.Upstreams, ro.KeyFile)
	if err != nil {
		return nil, err
	}
	dir := opts.Dirs.RelayDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	rx := NewExtProcServer(api, "", events)
	rx.Relayed = r
	rx.MaxBody = opts.MaxInspectBody
	if rx.Pins, err = openPins(opts); err != nil {
		return nil, err
	}
	socket := filepath.Join(dir, "extproc.sock")
	if err := rx.Listen(socket, opts.EnvoyUIDs); err != nil {
		return nil, err
	}
	if ro.UpstreamCA == "" {
		ro.UpstreamCA = DefaultRelayUpstreamCA
	}
	var ups []RelayUpstream
	for _, u := range r.Upstreams {
		ups = append(ups, u)
	}
	boot, err := RelayBootstrap(RelayEnvoyConfig{Listen: ro.Listen, ExtProcSocket: socket,
		AdminSocket: filepath.Join(dir, "admin.sock"), UpstreamCA: ro.UpstreamCA, Upstreams: ups})
	if err == nil {
		err = writeFileAtomic(filepath.Join(dir, "envoy.json"), boot, 0o600)
	}
	if err != nil {
		rx.Close()
		return nil, fmt.Errorf("relay bootstrap: %w", err)
	}
	gw.Relay = r
	key := "one of this process's own"
	if ro.KeyFile != "" {
		key = "from " + ro.KeyFile
	}
	fmt.Printf("relay: http://%s:%d/<host>/<path> for %s; Envoy on %s (bootstrap %s); signing key %s\n",
		r.Host, r.Port, strings.Join(r.UpstreamList(), ", "), ro.Listen, filepath.Join(dir, "envoy.json"), key)
	return rx, nil
}

// peerSelf is this replica's name, or "" with one.
func (s *ExtProcServer) peerSelf() string {
	if s.Peers == nil {
		return ""
	}
	return s.Peers.Self()
}
