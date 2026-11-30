// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

package clovisor

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	grpcstatus "google.golang.org/grpc/status"
)

// replayStream gives back a message already read, then the stream's own.
type replayStream struct {
	extprocv3.ExternalProcessor_ProcessServer
	first *extprocv3.ProcessingRequest
}

func (r *replayStream) Recv() (*extprocv3.ProcessingRequest, error) {
	if f := r.first; f != nil {
		r.first = nil
		return f, nil
	}
	return r.ExternalProcessor_ProcessServer.Recv()
}

// streamOwner is the replica that decides a stream, from its first
// message: the Actor's, beside the gateway; the one the token names, at
// the relay. "" if it cannot be told, and the stream is decided here.
func (s *ExtProcServer) streamOwner(first *extprocv3.ProcessingRequest) string {
	h := first.GetRequestHeaders()
	if h == nil {
		return ""
	}
	switch {
	case s.Gateway != nil:
		ref, err := substrateActor(attribute(first, SubstrateActorAttr), s.Gateway.TrustDomain)
		if err != nil {
			return ""
		}
		return s.Peers.Owner(ref.String())
	case s.Relayed != nil:
		return relayTokenOwner(headerValue(h.GetHeaders(), RelayHeader))
	}
	return ""
}

// forward sends the rest of a stream to the replica that owns it, and its
// answers back. If the owner cannot be reached, the request is refused,
// narrated: deciding it here would split the Actor's run.
func (s *ExtProcServer) forward(stream extprocv3.ExternalProcessor_ProcessServer, first *extprocv3.ProcessingRequest, owner string) error {
	target := "hook"
	if s.Relayed != nil {
		target = "relay"
	}
	s.Forwarded.Add(1)
	ctx := metadata.AppendToOutgoingContext(stream.Context(), peerForwardedKey, s.Peers.Self(), peerTargetKey, target)
	conn, err := s.Peers.conn(owner)
	var ps extprocv3.ExternalProcessor_ProcessClient
	if err == nil {
		ps, err = extprocv3.NewExternalProcessorClient(conn).Process(ctx)
	}
	if err == nil {
		err = ps.Send(first)
	}
	if err != nil {
		return stream.Send(s.ownerUnreachable(first, owner, err))
	}
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				ps.CloseSend()
				return
			}
			if ps.Send(m) != nil {
				return
			}
		}
	}()
	answered := false
	for {
		m, err := ps.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			if !answered {
				return stream.Send(s.ownerUnreachable(first, owner, err))
			}
			return err
		}
		answered = true
		if err := stream.Send(m); err != nil {
			return err
		}
	}
}

// ownerUnreachable refuses a request whose replica could not be reached.
func (s *ExtProcServer) ownerUnreachable(first *extprocv3.ProcessingRequest, owner string, err error) *extprocv3.ProcessingResponse {
	hm := first.GetRequestHeaders().GetHeaders()
	d := HTTPData{Method: headerValue(hm, ":method"), Host: headerValue(hm, ":authority"), Path: headerValue(hm, ":path"),
		Decision: "deny", Enforced: true, Reason: "replica " + owner + " unreachable"}
	d.Message = fmt.Sprintf("The Clovisor replica that decides for this Actor, %s, could not be reached; the request was not sent. Retry shortly.", owner)
	log.Printf("ext_proc: forwarding %s %s%s to replica %s: %v", d.Method, d.Host, d.Path, owner, err)
	return s.denyStatus(d, "", typev3.StatusCode_ServiceUnavailable)
}

// PeerServer is the replica's peer listener: streams other replicas
// forward to the ext_proc they name.
type PeerServer struct {
	extprocv3.UnimplementedExternalProcessorServer
	hook, relay *ExtProcServer
	grpc        *grpc.Server
	ln          net.Listener
}

// ListenPeers serves forwarded streams on g, to hook (the gateway's
// ext_proc) and relay (the relay's; nil if none).
func ListenPeers(g GatewayTLS, hook, relay *ExtProcServer) (*PeerServer, error) {
	ln, err := listenTLS(g, []string{"h2"})
	if err != nil {
		return nil, fmt.Errorf("replicas: %w", err)
	}
	p := &PeerServer{hook: hook, relay: relay, ln: ln, grpc: grpc.NewServer()}
	extprocv3.RegisterExternalProcessorServer(p.grpc, p)
	return p, nil
}

// Process decides a forwarded stream here, never forwarding it again.
func (p *PeerServer) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	if forwardedFrom(stream.Context()) == "" {
		return grpcstatus.Error(codes.PermissionDenied, "the peer listener takes streams other replicas forward")
	}
	md, _ := metadata.FromIncomingContext(stream.Context())
	target := ""
	if v := md.Get(peerTargetKey); len(v) > 0 {
		target = v[0]
	}
	switch {
	case target == "relay" && p.relay != nil:
		return p.relay.Process(stream)
	case target == "hook" && p.hook != nil:
		return p.hook.Process(stream)
	}
	return grpcstatus.Errorf(codes.InvalidArgument, "no ext_proc %q here", target)
}

// Serve blocks until Close.
func (p *PeerServer) Serve() error {
	err := p.grpc.Serve(p.ln)
	if errors.Is(err, grpc.ErrServerStopped) {
		return nil
	}
	return err
}

// Close stops serving.
func (p *PeerServer) Close() { p.grpc.Stop() }

// relayTokenOwner is the replica a relay token names, unverified: the
// owner verifies it.
func relayTokenOwner(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 6 || parts[0] != "v1" || parts[4] == "-" {
		return ""
	}
	return parts[4]
}
