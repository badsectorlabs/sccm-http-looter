package main

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"
)

func createCustomHTTPClient(userAgent string, validate bool, httpTimeout string, auth authConfig) http.Client {
	mode := auth.mode()
	transport := &http.Transport{
		// NTLM binds authentication to the TCP connection, so keep-alives must
		// stay on for it; otherwise keep the original no-keep-alive behavior.
		DisableKeepAlives: mode != "ntlm",
		TLSClientConfig: &tls.Config{
			Renegotiation:      tls.RenegotiateOnceAsClient,
			InsecureSkipVerify: validate,
		},
	}

	customTimeout, err := time.ParseDuration(httpTimeout)
	if err != nil {
		slog.Error(fmt.Sprintf("Unable to parse HTTP Timeout value: %s", httpTimeout))
		os.Exit(1)
	}

	// Base round tripper sets the User-Agent on every request.
	var rt http.RoundTripper = &customTransport{
		Transport: transport,
		UserAgent: userAgent,
	}

	switch mode {
	case "ntlm":
		if auth.username == "" {
			slog.Error("NTLM auth requires -username")
			os.Exit(1)
		}

		var secret string
		var hashed bool

		if auth.password != "" {
			secret, hashed = auth.password, false
		} else if auth.hash != "" {
			if !validNTHash(auth.hash) {
				slog.Error("NTLM -hash must be a 32-char hex NT hash (optionally LM:NT)")
				os.Exit(1)
			}
			secret, hashed = auth.hash, true
		} else {
			slog.Error("NTLM auth requires either -password or -hash")
			os.Exit(1)
		}
		rt = &ntlmRoundTripper{next: rt, username: auth.principal(), secret: secret, hashed: hashed}
	case "kerberos":
		cl, spn := buildKerberosClient(auth)
		rt = &spnegoRoundTripper{next: rt, cl: cl, spn: spn}
	default:
		// anonymous
	}

	// Create a custom http.Client
	client := &http.Client{
		Timeout:   customTimeout,
		Transport: rt,
	}

	return *client
}

// customTransport is a custom http.RoundTripper that sets the User-Agent header
type customTransport struct {
	Transport http.RoundTripper
	UserAgent string
}

func (t *customTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", t.UserAgent)
	return t.Transport.RoundTrip(req)
}
