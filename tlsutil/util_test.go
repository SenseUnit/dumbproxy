package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type testPKI struct {
	caFile        string
	caCert        *x509.Certificate
	caKey         *ecdsa.PrivateKey
	legitCert     tls.Certificate
	mismatchCert  tls.Certificate
	untrustedCert tls.Certificate
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().Add(-time.Hour)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dumbproxy test CA"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write CA PEM: %v", err)
	}

	return &testPKI{
		caFile:        caFile,
		caCert:        caCert,
		caKey:         caKey,
		legitCert:     issueLeafCert(t, caCert, caKey, 2, "legit.example.com"),
		mismatchCert:  issueLeafCert(t, caCert, caKey, 3, "other.example.com"),
		untrustedCert: issueLeafCert(t, nil, nil, 4, "attacker.invalid"),
	}
}

func issueLeafCert(t *testing.T, parent *x509.Certificate, signer *ecdsa.PrivateKey, serial int64, dnsName string) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	now := time.Now().Add(-time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}

	signingParent := tmpl
	var signingKey any = key
	if parent != nil && signer != nil {
		signingParent = parent
		signingKey = signer
	} else {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, signingParent, &key.PublicKey, signingKey)
	if err != nil {
		t.Fatalf("create leaf cert %q: %v", dnsName, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf cert %q: %v", dnsName, err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}
}

func startTLSServer(t *testing.T, cert tls.Certificate) (string, <-chan string) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}

	sniCh := make(chan string, 8)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				srvCfg := &tls.Config{
					Certificates: []tls.Certificate{cert},
					GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
						select {
						case sniCh <- chi.ServerName:
						default:
						}
						return nil, nil
					},
				}
				srvConn := tls.Server(c, srvCfg)
				_ = srvConn.Handshake()
			}(rawConn)
		}
	}()

	return ln.Addr().String(), sniCh
}

func performHandshake(t *testing.T, addr string, rawURL string) error {
	t.Helper()

	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse URL %q: %v", rawURL, err)
	}
	cfg, err := TLSConfigFromURL(u)
	if err != nil {
		t.Fatalf("TLSConfigFromURL(%q): %v", rawURL, err)
	}
	factory, err := TLSFactoryFromURL(u)
	if err != nil {
		t.Fatalf("TLSFactoryFromURL(%q): %v", rawURL, err)
	}

	rawConn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))

	tlsConn := factory(rawConn, cfg)
	hs, ok := tlsConn.(interface{ Handshake() error })
	if !ok {
		t.Fatalf("wrapped conn %T does not implement Handshake()", tlsConn)
	}
	return hs.Handshake()
}

func TestTLSFactoryFromURL_UTLSVerifyConnection(t *testing.T) {
	pki := newTestPKI(t)
	caParam := url.QueryEscape(pki.caFile)

	tests := []struct {
		name        string
		serverCert  tls.Certificate
		proxyURL    string
		wantErr     bool
		expectedSNI string
	}{
		{
			name:       "utls-fp with sni rejects untrusted self-signed cert",
			serverCert: pki.untrustedCert,
			proxyURL:   "https://legit.example.com:443?utls-fp=HelloChrome_Auto&sni=front.example.net&cafile=" + caParam,
			wantErr:    true,
		},
		{
			name:       "utls-fp with peername rejects untrusted self-signed cert",
			serverCert: pki.untrustedCert,
			proxyURL:   "https://127.0.0.1:443?utls-fp=HelloChrome_Auto&peername=legit.example.com&cafile=" + caParam,
			wantErr:    true,
		},
		{
			name:       "utls-fp with sni rejects CA-signed cert with mismatched name",
			serverCert: pki.mismatchCert,
			proxyURL:   "https://legit.example.com:443?utls-fp=HelloChrome_Auto&sni=front.example.net&cafile=" + caParam,
			wantErr:    true,
		},
		{
			name:       "utls-fp with peername rejects CA-signed cert with mismatched name",
			serverCert: pki.mismatchCert,
			proxyURL:   "https://127.0.0.1:443?utls-fp=HelloChrome_Auto&peername=legit.example.com&cafile=" + caParam,
			wantErr:    true,
		},
		{
			name:        "utls-fp with sni accepts valid CA-signed cert and preserves spoofed SNI",
			serverCert:  pki.legitCert,
			proxyURL:    "https://legit.example.com:443?utls-fp=HelloChrome_Auto&sni=front.example.net&cafile=" + caParam,
			wantErr:     false,
			expectedSNI: "front.example.net",
		},
		{
			name:        "utls-fp with peername accepts valid CA-signed cert",
			serverCert:  pki.legitCert,
			proxyURL:    "https://127.0.0.1:443?utls-fp=HelloChrome_Auto&peername=legit.example.com&cafile=" + caParam,
			wantErr:     false,
			expectedSNI: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, sniCh := startTLSServer(t, tc.serverCert)
			err := performHandshake(t, addr, tc.proxyURL)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected handshake error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected handshake error: %v", err)
			}
			select {
			case gotSNI := <-sniCh:
				if gotSNI != tc.expectedSNI {
					t.Fatalf("server observed SNI %q, want %q", gotSNI, tc.expectedSNI)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for server ClientHelloInfo")
			}
		})
	}
}

func TestTLSFactoryFromURL_UTLSVerifyPeerCertificate(t *testing.T) {
	pki := newTestPKI(t)
	addr, _ := startTLSServer(t, pki.legitCert)

	u, err := url.Parse("https://legit.example.com:443?utls-fp=HelloChrome_Auto&cafile=" + url.QueryEscape(pki.caFile))
	if err != nil {
		t.Fatalf("parse URL: %v", err)
	}
	cfg, err := TLSConfigFromURL(u)
	if err != nil {
		t.Fatalf("TLSConfigFromURL: %v", err)
	}
	factory, err := TLSFactoryFromURL(u)
	if err != nil {
		t.Fatalf("TLSFactoryFromURL: %v", err)
	}

	sentinelErr := errors.New("verify peer rejected")
	var called int
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		called++
		if len(rawCerts) == 0 || len(verifiedChains) == 0 {
			return errors.New("missing peer certs or verified chains")
		}
		return sentinelErr
	}

	rawConn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))

	tlsConn := factory(rawConn, cfg)
	hs := tlsConn.(interface{ Handshake() error })
	err = hs.Handshake()
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("expected VerifyPeerCertificate error %v, got %v", sentinelErr, err)
	}
	if called != 1 {
		t.Fatalf("VerifyPeerCertificate call count = %d, want 1", called)
	}
}

func TestCastVerifyConnectionNil(t *testing.T) {
	if got := castVerifyConnectionToUVerifyConnection(nil); got != nil {
		t.Fatalf("expected nil callback for nil input, got non-nil")
	}
}
