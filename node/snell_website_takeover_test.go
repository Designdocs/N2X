//go:build sing

package node

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Designdocs/N2X/api/panel"
	"github.com/Designdocs/N2X/conf"
	"github.com/Designdocs/N2X/core/sing"
	"github.com/Designdocs/N2X/limiter"
	"github.com/sagernet/sing-snell/snellv6"
	M "github.com/sagernet/sing/common/metadata"
)

func TestSnellTakesOverReleasedWebsitePort(t *testing.T) {
	t.Run("free website port", func(t *testing.T) { testSnellWebsitePorts(t, false) })
	t.Run("occupied website port", func(t *testing.T) { testSnellWebsitePorts(t, true) })
}

func testSnellWebsitePorts(t *testing.T, occupied bool) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "external") }))
	defer server.Close()
	pair := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := validDNSCertConfig(t)
	cfg.CertMode = "file"
	if err := os.WriteFile(cfg.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	origin := panel.SnellWebsiteFallback{ServerName: server.Certificate().DNSNames[0], ServerPort: uint16(server.Listener.Addr().(*net.TCPAddr).Port)}
	public, err := net.Listen("tcp4", "127.0.0.1:8443")
	if err != nil {
		public, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	address := public.Addr().String()
	port := public.Addr().(*net.TCPAddr).Port
	public.Close()
	body := fmt.Sprintf(`{"server_port":%d,"version":6,"psk":"test-shared-key","website_fallback":{"server_name":%q,"server_port":%d},"base_config":{"push_interval":60,"pull_interval":60}}`, port, origin.ServerName, origin.ServerPort)
	const userKey = "00000000-0000-0000-0000-000000000001"
	panelServer := fakePanel(t, &body, `{"users":[{"id":1,"uuid":"`+userKey+`"}]}`)
	api, err := panel.New(&conf.ApiConfig{APIHost: panelServer.URL, Key: "token", NodeType: "snell", NodeID: 1})
	if err != nil {
		t.Fatal(err)
	}
	core, err := sing.New(&conf.CoreConfig{Type: "sing", SingConfig: conf.NewSingConfig()})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	limiter.Init()
	c := NewController(core, api, &conf.Options{ListenIP: "127.0.0.1", CertConfig: cfg, SingOptions: conf.NewSingOptions()}, nil)
	// Exercise the production HTTPS port when it is available on loopback.
	aux, err := net.Listen("tcp4", "127.0.0.1:443")
	if err != nil {
		aux, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	extra := aux.Addr().String()
	c.publicWebsites = newPublicSnellWebsites(aux.Addr().(*net.TCPAddr).Port)
	defer aux.Close()
	if !occupied {
		aux.Close()
	}
	c.websites.roots = roots
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: origin.ServerName}}}
	read := func(address string) (string, error) {
		resp, err := client.Get("https://" + address + "/")
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 || !resp.TLS.PeerCertificates[0].Equal(server.Certificate()) {
			return "", fmt.Errorf("wrong response or certificate")
		}
		page, err := io.ReadAll(resp.Body)
		return string(page), err
	}
	time.Sleep(snellWebsiteRetryInterval + 100*time.Millisecond)
	if page, err := read(address); err != nil || page != "external" {
		t.Fatalf("external listener interrupted: %q %v", page, err)
	}
	if occupied {
		if c.publicWebsites.sites[c] != nil {
			t.Fatal("occupied port taken over")
		}
		t.Logf("Occupied %s was skipped; original node port %s served HTTPS", extra, address)
		return
	}
	if page, err := read(extra); err != nil || page != "external" {
		t.Fatalf("extra web port %s: %q %v", extra, page, err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	defer target.Close()
	probeSnell := func(addr string) error {
		sc, err := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte("test-shared-key"), UserKey: []byte(userKey), Mode: snellv6.ModeDefault})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(3 * time.Second))
		tunnel := sc.DialEarlyConn(raw, M.ParseSocksaddr(target.Listener.Addr().String()))
		defer tunnel.Close()
		if _, err = io.WriteString(tunnel, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"); err != nil {
			return err
		}
		var hdr [5]byte
		if _, err = io.ReadFull(tunnel, hdr[:]); err == nil && string(hdr[:]) != "HTTP/" {
			t.Fatalf("unexpected tunnel response: %q", hdr)
		}
		return err
	}
	if err := probeSnell(address); err != nil {
		t.Fatalf("Snell node port: %v", err)
	}
	if err := probeSnell(extra); err == nil || os.IsTimeout(err) {
		t.Fatalf("Snell credentials on website port: %v", err)
	}
	server.Close()
	released := time.Now()
	deadline := time.Now().Add(3 * snellWebsiteRetryInterval)
	for time.Now().Before(deadline) {
		if page, err := read(address); err == nil && strings.Contains(page, "<title>") {
			extraPage, err := read(extra)
			if err != nil || extraPage != page {
				t.Fatalf("extra port %s differs: %v", extra, err)
			}
			t.Logf("Website-only listener %s returned the same page and leaf certificate as %s", extra, address)
			t.Logf("Snell entry served the built-in page and original certificate %v after release", time.Since(released))
			// A panel switch to the HTTPS port must release the optional listener
			// before the protocol core binds its primary socket.
			body = strings.Replace(body, fmt.Sprintf(`"server_port":%d`, port), fmt.Sprintf(`"server_port":%d`, c.publicWebsites.port), 1)
			if err := c.nodeInfoMonitor(); err != nil {
				t.Fatal(err)
			}
			if c.publicWebsites.sites[c] != nil || c.info.Common.ServerPort != c.publicWebsites.port {
				t.Fatal("optional listener clashed with primary node port")
			}
			if nodePage, err := read(extra); err != nil || nodePage != page {
				t.Fatalf("primary node on %s: %v", extra, err)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("built-in HTTPS did not take over the released port")
}
