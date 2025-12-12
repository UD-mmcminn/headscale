package hscontrol

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

func TestTLSSettingsRequireClientCert(t *testing.T) {
	base := filepath.Join("testdata", "mtls")

	cfg := &types.Config{
		ServerURL: "https://localhost",
		TLS: types.TLSConfig{
			CertPath:          filepath.Join(base, "server.crt"),
			KeyPath:           filepath.Join(base, "server.key"),
			ClientCAPaths:     []string{filepath.Join(base, "ca1.crt")},
			RequireClientCert: true,
		},
	}

	h := &Headscale{cfg: cfg}

	tlsConfig, err := h.getTLSSettings()
	require.NoError(t, err)
	require.NotNil(t, tlsConfig)
	require.Equal(t, tls.RequireAndVerifyClientCert, tlsConfig.ClientAuth)
	require.NotNil(t, tlsConfig.ClientCAs)

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	server := httptest.NewUnstartedServer(handler)
	server.TLS = tlsConfig
	server.StartTLS()
	defer server.Close()

	rootCAs := mustLoadCAPool(t, filepath.Join(base, "ca1.crt"))

	clientTLS := &tls.Config{
		RootCAs: rootCAs,
		Certificates: []tls.Certificate{
			mustLoadClientCert(t, filepath.Join(base, "client1.crt"), filepath.Join(base, "client1.key")),
		},
	}

	httpClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}

	resp, err := httpClient.Get(server.URL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// Missing client cert should be rejected during handshake.
	httpClientNoCert := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: rootCAs},
		},
	}
	_, err = httpClientNoCert.Get(server.URL)
	require.Error(t, err)

	// Client cert signed by an untrusted CA should be rejected.
	httpClientWrongCA := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: rootCAs,
				Certificates: []tls.Certificate{
					mustLoadClientCert(t, filepath.Join(base, "client2.crt"), filepath.Join(base, "client2.key")),
				},
			},
		},
	}
	_, err = httpClientWrongCA.Get(server.URL)
	require.Error(t, err)
}

func mustLoadClientCert(t *testing.T, certPath, keyPath string) tls.Certificate {
	t.Helper()

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	require.NoError(t, err)

	return cert
}

func mustLoadCAPool(t *testing.T, caPath string) *x509.CertPool {
	t.Helper()

	caData, err := os.ReadFile(caPath)
	require.NoError(t, err)

	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caData))

	return pool
}
