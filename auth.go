package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/Azure/go-ntlmssp"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

type authConfig struct {
	username string
	password string
	domain   string
	hash     string
	server   string
	dc       string
	spnHost  string
	kerberos bool
}

func (a authConfig) resolvedCCache() string {
	return strings.TrimPrefix(os.Getenv("KRB5CCNAME"), "FILE:")
}

func (a authConfig) mode() string {
	switch {
	case a.kerberos:
		return "kerberos"
	case a.username != "", a.password != "", a.hash != "":
		return "ntlm"
	default:
		return ""
	}
}

func validNTHash(s string) bool {
	parts := strings.Split(s, ":")
	if len(parts) > 2 {
		return false
	}
	for _, p := range parts {
		if len(p) != 32 {
			return false
		}
		_, err := hex.DecodeString(p)
		if err != nil {
			return false
		}
	}
	return true
}

func (a authConfig) principal() string {
	if a.domain != "" {
		return a.domain + "\\" + a.username
	}
	return a.username
}

type ntlmRoundTripper struct {
	next     http.RoundTripper
	username string
	secret   string
	hashed   bool
}

func (t *ntlmRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Try unauthenticated first, in case the connection is already trusted.
	resp, err := t.next.RoundTrip(req.Clone(req.Context()))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}
	schema, ok := ntlmSchema(resp.Header)
	if !ok {
		return resp, nil // server is not offering NTLM/Negotiate
	}
	drainResp(resp)

	// Step 1: send the NEGOTIATE (type 1) message.
	negotiate, err := ntlmssp.NewNegotiateMessage("", "")
	if err != nil {
		return nil, err
	}
	req1 := req.Clone(req.Context())
	req1.Header.Set("Authorization", schema+" "+base64.StdEncoding.EncodeToString(negotiate))
	resp, err = t.next.RoundTrip(req1)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil // accepted without a challenge, or a different error
	}
	challenge, ok := ntlmToken(resp.Header, schema)
	drainResp(resp)
	if !ok || len(challenge) == 0 {
		return resp, nil
	}

	// Step 2: answer with the AUTHENTICATE (type 3) message.
	var opts *ntlmssp.AuthenticateMessageOptions
	if t.hashed {
		opts = &ntlmssp.AuthenticateMessageOptions{PasswordHashed: true}
	}
	authenticate, err := ntlmssp.NewAuthenticateMessage(challenge, t.username, t.secret, opts)
	if err != nil {
		return nil, err
	}
	req2 := req.Clone(req.Context())
	req2.Header.Set("Authorization", schema+" "+base64.StdEncoding.EncodeToString(authenticate))
	return t.next.RoundTrip(req2)
}

// ntlmSchema reports the auth scheme to use from a 401's WWW-Authenticate headers,
// preferring raw NTLM over Negotiate.
func ntlmSchema(h http.Header) (string, bool) {
	negotiate := false
	for _, v := range h.Values("Www-Authenticate") {
		switch {
		case strings.EqualFold(firstField(v), "NTLM"):
			return "NTLM", true
		case strings.EqualFold(firstField(v), "Negotiate"):
			negotiate = true
		}
	}
	if negotiate {
		return "Negotiate", true
	}
	return "", false
}

// ntlmToken extracts and decodes the base64 challenge token carried by the
// WWW-Authenticate header for the given scheme.
func ntlmToken(h http.Header, schema string) ([]byte, bool) {
	prefix := schema + " "
	for _, v := range h.Values("Www-Authenticate") {
		if len(v) > len(prefix) && strings.EqualFold(v[:len(prefix)], prefix) {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[len(prefix):]))
			if err != nil {
				return nil, false
			}
			return b, true
		}
	}
	return nil, false
}

func firstField(s string) string {
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i]
	}
	return s
}

// drainResp consumes and closes a response body so the connection returns to
// the pool and can be reused for the next handshake step.
func drainResp(resp *http.Response) {
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

// spnegoRoundTripper adds a Kerberos SPNEGO (Negotiate) header on every request
// using tickets from the provided client.
type spnegoRoundTripper struct {
	next http.RoundTripper
	cl   *client.Client
	spn  string
}

func (t *spnegoRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := spnego.SetSPNEGOHeader(t.cl, req, t.spn); err != nil {
		return nil, fmt.Errorf("setting SPNEGO header: %w", err)
	}
	return t.next.RoundTrip(req)
}

// buildKerberosClient loads the ccache and builds a gokrb5 client, returning it
// together with the SPN to request for the distribution point (HTTP/<server>).
// It exits the process with a clear message on any setup failure.
func buildKerberosClient(a authConfig) (*client.Client, string) {
	ccachePath := a.resolvedCCache()
	if ccachePath == "" {
		slog.Error("Kerberos auth requires the KRB5CCNAME environment variable to point to a ccache")
		os.Exit(1)
	}

	ccache, err := credentials.LoadCCache(ccachePath)
	if err != nil {
		slog.Error(fmt.Sprintf("Unable to load ccache %s: %v", ccachePath, err))
		os.Exit(1)
	}

	realm := ccache.GetClientRealm()
	if realm == "" {
		realm = strings.ToUpper(a.domain)
	}
	if realm == "" {
		slog.Error("Ccache has no client realm; set -domain to the kerberos realm")
		os.Exit(1)
	}

	if a.dc == "" {
		slog.Error("Kerberos auth requires -dc (the KDC host or IP)")
		os.Exit(1)
	}
	kdc := a.dc

	// The SPN is keyed by the DP's hostname.
	// Prefer -spn-host; otherwise fall back to -server
	spnHost := a.spnHost
	if spnHost == "" {
		if net.ParseIP(a.server) != nil {
			slog.Error("Cannot build kerberos SPN: -server is an IP, set -spn-host to the DP hostname")
			os.Exit(1)
		}
		spnHost = a.server
	}

	// Generate a minimal krb5 config so TGS-REQs can find the KDC.
	cfgStr := fmt.Sprintf(
		"[libdefaults]\ndefault_realm = %s\ndns_lookup_kdc = false\n\n[realms]\n%s = {\nkdc = %s\n}\n",
		realm, realm, kdc,
	)
	cfg, err := config.NewFromString(cfgStr)
	if err != nil {
		slog.Error(fmt.Sprintf("Unable to build kerberos config: %v", err))
		os.Exit(1)
	}

	cl, err := client.NewFromCCache(ccache, cfg, client.DisablePAFXFAST(true))
	if err != nil {
		slog.Error(fmt.Sprintf("Unable to create kerberos client from ccache: %v", err))
		os.Exit(1)
	}

	return cl, "HTTP/" + spnHost
}
