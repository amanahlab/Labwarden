package api

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// malformedHopEvery bounds the malformed X-Forwarded-For warnings per proxy.
const malformedHopEvery = time.Hour

// ParseTrustedProxies reads LABWARDEN_TRUSTED_PROXIES: IP addresses or CIDR
// ranges, separated by commas or spaces.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q is not an IP address or CIDR range", f)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func (s *Server) trustedProxy(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// peerAddr is the address of the TCP peer, which the client cannot forge.
func peerAddr(r *http.Request) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap(), true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	return a.Unmap(), err == nil
}

// clientIP returns the address of the client behind r. X-Forwarded-For is
// only believed when the peer is a trusted proxy, and then only up to the
// first hop that is not itself trusted: everything left of that hop was
// written by the client and can be anything.
func (s *Server) clientIP(r *http.Request) string {
	peer, ok := peerAddr(r)
	if !ok {
		return r.RemoteAddr
	}
	if !s.trustedProxy(peer) {
		return peer.String()
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			// A malformed hop: stop at the last address we could trust.
			// Name the peer, not an address taken from the header, so the
			// header cannot pick the key or the logged value.
			s.warnMalformedHop(peer)
			break
		}
		client = a.Unmap()
		if !s.trustedProxy(client) {
			break
		}
	}
	return client.String()
}

// warnMalformedHop tells the operator, at most once per proxy every
// malformedHopEvery, that a trusted proxy sent an X-Forwarded-For hop that is
// not an IP address, so its clients all share the proxy's address (and its
// lockouts). The header is not logged: part of it was written by the client.
func (s *Server) warnMalformedHop(proxy netip.Addr) {
	now := time.Now()
	if v, loaded := s.hopWarned.LoadOrStore(proxy, now); loaded {
		last := v.(time.Time)
		if now.Sub(last) < malformedHopEvery || !s.hopWarned.CompareAndSwap(proxy, last, now) {
			return
		}
	}
	s.log.Warn("trusted proxy sent an X-Forwarded-For hop that is not an IP address; using the proxy's address as the client address",
		"proxy", proxy.String())
}

// viaHTTPS reports whether the client reached us over TLS, directly or
// through a trusted proxy that says so.
func (s *Server) viaHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	peer, ok := peerAddr(r)
	return ok && s.trustedProxy(peer) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}
