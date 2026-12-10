package ratls

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
)

func serve(t *testing.T, id *Identity) string {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{id.Cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	return ln.Addr().String()
}

func TestHandshakePolicy(t *testing.T) {
	pub, vk, _ := ed25519.GenerateKey(nil)
	mr := quote.HashHex([]byte("compose"))
	v := quote.SimVerifier{Roots: []ed25519.PublicKey{pub}}
	p := policy.Policy{MinTCB: 3, MaxAge: time.Hour, Allow: policy.StaticAllowlist{mr: true}}

	mk := func(tcb uint32, debug bool, img string) *Identity {
		id, err := Issue(func(rd string) ([]byte, error) {
			return quote.SignSim(vk, quote.Body{TCB: tcb, Debug: debug, MRImage: img, ReportData: rd, IssuedAt: time.Now().Unix()}).Marshal(), nil
		}, []string{"localhost"}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	cases := []struct {
		id   *Identity
		want policy.Reason
	}{
		{mk(5, false, mr), policy.OK},
		{mk(2, false, mr), policy.StaleTCB},
		{mk(5, true, mr), policy.Debug},
		{mk(5, false, quote.HashHex([]byte("other"))), policy.UnknownMeasurement},
	}
	for _, c := range cases {
		addr := serve(t, c.id)
		var got Result
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, ClientConfig(v, p, func(r Result) { got = r }))
		if conn != nil {
			conn.Close()
		}
		if r := policy.ReasonOf(got.Err); r != c.want {
			t.Fatalf("want %s got %s (%v)", c.want, r, got.Err)
		}
		if c.want != policy.OK {
			var rej *policy.Rejection
			if err == nil || !errors.As(err, &rej) {
				t.Fatalf("handshake should fail with Rejection, got %v", err)
			}
		}
	}
}
