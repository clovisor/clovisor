// Copyright (c) Authors of Clovisor
//
// All rights reserved. This program and the accompanying materials
// are made available under the terms of the Apache License, Version 2.0
// which accompanies this distribution, and is available at
// http://www.apache.org/licenses/LICENSE-2.0

// relay is the 8.0 spike's stand-in for Clovisor's relay: what reaches a
// destination in the cluster that an Actor's base URL names, through
// Substrate's egress gateway. It logs each request (the hook's
// x-clovisor-* headers, the body's length and hash, the caller's address)
// and:
//
//	/<host>/<path>         forwards to http://<host>/<path>, for hosts in
//	                       -upstreams, streaming the answer as it comes
//	/_relay/echo           answers with what it received, as JSON
//	/_relay/hold?s=N       answers after N seconds
//	/_relay/sse?n=N&gap=MS N server-sent events, MS apart
//
// -tls serves the same on a second port with a certificate of its own, to
// show what the gateway's terminated chain does with it.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	listen    = flag.String("listen", ":8080", "plain HTTP listen address")
	tlsListen = flag.String("tls", "", "also serve HTTPS here, with a self-signed certificate for -name")
	name      = flag.String("name", "relay.clovisor-system.svc.cluster.local", "the name in the self-signed certificate")
	upstreams = flag.String("upstreams", "", "comma-separated hosts /<host>/... may forward to")
)

type seen struct {
	Method, Path, Host, Remote string
	Clovisor                   map[string]string
	BodyBytes                  int
	BodySHA256                 string
}

func main() {
	flag.Parse()
	allowed := map[string]bool{}
	for _, h := range strings.Split(*upstreams, ",") {
		if h != "" {
			allowed[h] = true
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		s := seen{Method: r.Method, Path: r.URL.RequestURI(), Host: r.Host, Remote: r.RemoteAddr,
			Clovisor: map[string]string{}, BodyBytes: len(body), BodySHA256: hex.EncodeToString(sum[:])[:16]}
		for k, v := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-clovisor-") {
				s.Clovisor[strings.ToLower(k)] = strings.Join(v, ",")
			}
		}
		tls := ""
		if r.TLS != nil {
			tls = " tls"
		}
		log.Printf("in%s %s %s from %s clovisor=%v body=%dB sha=%s", tls, r.Method, s.Path, r.RemoteAddr, s.Clovisor, s.BodyBytes, s.BodySHA256)
		defer func() { log.Printf("done %s %s in %s", r.Method, s.Path, time.Since(start).Round(time.Millisecond)) }()
		switch {
		case r.URL.Path == "/_relay/echo":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(s)
		case r.URL.Path == "/_relay/hold":
			n, _ := strconv.Atoi(r.URL.Query().Get("s"))
			time.Sleep(time.Duration(n) * time.Second)
			fmt.Fprintf(w, "held %ds\n", n)
		case r.URL.Path == "/_relay/sse":
			n, _ := strconv.Atoi(r.URL.Query().Get("n"))
			gap, _ := strconv.Atoi(r.URL.Query().Get("gap"))
			w.Header().Set("Content-Type", "text/event-stream")
			for i := 0; i < n; i++ {
				fmt.Fprintf(w, "event: tick\ndata: {\"i\":%d,\"at\":%q}\n\n", i, time.Now().Format("15:04:05.000"))
				w.(http.Flusher).Flush()
				time.Sleep(time.Duration(gap) * time.Millisecond)
			}
		default:
			rest := strings.TrimPrefix(r.URL.Path, "/")
			host, path, _ := strings.Cut(rest, "/")
			if !allowed[host] {
				http.Error(w, "relay: no upstream "+host, http.StatusNotFound)
				return
			}
			target := &url.URL{Scheme: "http", Host: host}
			rp := &httputil.ReverseProxy{
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.SetURL(target)
					pr.Out.URL.Path = "/" + path
					pr.Out.URL.RawPath = ""
					pr.Out.Host = host
					for k := range pr.Out.Header {
						if strings.HasPrefix(strings.ToLower(k), "x-clovisor-") {
							pr.Out.Header.Del(k)
						}
					}
				},
				FlushInterval: -1,
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			rp.ServeHTTP(w, r)
		}
	})
	if *tlsListen != "" {
		go func() {
			srv := &http.Server{Addr: *tlsListen, Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{selfSigned(*name)}}}
			log.Printf("relay (https) on %s", *tlsListen)
			log.Fatal(srv.ListenAndServeTLS("", ""))
		}()
	}
	log.Printf("relay on %s, upstreams %v", *listen, allowed)
	log.Fatal(http.ListenAndServe(*listen, mux))
}

func selfSigned(name string) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}
