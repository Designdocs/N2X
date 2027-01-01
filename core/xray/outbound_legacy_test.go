package xray

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Designdocs/N2X/conf"
	"github.com/xtls/xray-core/core"
	"google.golang.org/protobuf/proto"
)

func buildOutboundFile(t *testing.T, entry string) (*core.OutboundHandlerConfig, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "custom_outbound.json")
	if err := os.WriteFile(path, []byte("["+entry+"]"), 0o600); err != nil {
		t.Fatal(err)
	}
	definitions, err := readOutboundDefinitions(&conf.XrayConfig{OutboundConfigPath: path})
	if err != nil {
		return nil, err
	}
	return definitions[0].config, nil
}

// Files written by earlier releases and install scripts must build into the
// same outbound as the format the core accepts today.
func TestRemovedOutboundFormatsStillBuild(t *testing.T) {
	const id = "5f0c1b9e-0d6a-4a53-9c43-8f1f2c0e7a11"
	for _, tc := range []struct{ name, legacy, current string }{
		{
			"socks with user",
			`{"tag":"a","protocol":"socks","settings":{"servers":[{"address":"s.example","port":1080,"users":[{"user":"u","pass":"p","level":1}]}]}}`,
			`{"tag":"a","protocol":"socks","settings":{"address":"s.example","port":1080,"user":"u","pass":"p","level":1}}`,
		},
		{
			"socks without user",
			`{"tag":"a","protocol":"SOCKS","settings":{"Servers":[{"address":"127.0.0.1","port":40000}]}}`,
			`{"tag":"a","protocol":"socks","settings":{"address":"127.0.0.1","port":40000}}`,
		},
		{
			"http keeps headers",
			`{"protocol":"http","settings":{"headers":{"X-A":"b"},"servers":[{"address":"h.example","port":8080,"users":[{"user":"u","pass":"p"}]}]}}`,
			`{"protocol":"http","settings":{"headers":{"X-A":"b"},"address":"h.example","port":8080,"user":"u","pass":"p"}}`,
		},
		{
			"shadowsocks",
			`{"protocol":"shadowsocks","settings":{"servers":[{"address":"h.example","port":1,"method":"aes-128-gcm","password":"p"}]}}`,
			`{"protocol":"shadowsocks","settings":{"address":"h.example","port":1,"method":"aes-128-gcm","password":"p"}}`,
		},
		{
			"trojan",
			`{"protocol":"trojan","settings":{"servers":[{"address":"h.example","port":443,"password":"p"}]},"streamSettings":{"security":"tls"}}`,
			`{"protocol":"trojan","settings":{"address":"h.example","port":443,"password":"p"},"streamSettings":{"security":"tls"}}`,
		},
		{
			"vmess with mux",
			`{"protocol":"vmess","settings":{"vnext":[{"address":"h.example","port":443,"users":[{"id":"` + id + `","security":"auto"}]}]},"mux":{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"allow"}}`,
			`{"protocol":"vmess","settings":{"address":"h.example","port":443,"id":"` + id + `","security":"auto","multiplex":{"maxInnerConns":128,"xudpMaxInnerConns":16,"xudpProxyUDP443":"allow"}}}`,
		},
		{
			"vless with disabled mux",
			`{"protocol":"vless","settings":{"vnext":[{"address":"h.example","port":443,"users":[{"id":"` + id + `","flow":"xtls-rprx-vision","encryption":"none"}]}]},"streamSettings":{"security":"tls"},"mux":{"enabled":false,"concurrency":-1}}`,
			`{"protocol":"vless","settings":{"address":"h.example","port":443,"id":"` + id + `","flow":"xtls-rprx-vision","encryption":"none"},"streamSettings":{"security":"tls"}}`,
		},
		{
			"vless with UDP mux only",
			`{"protocol":"vless","settings":{"address":"h.example","port":443,"id":"` + id + `","encryption":"none"},"mux":{"enabled":true,"concurrency":-1,"xudpConcurrency":8}}`,
			`{"protocol":"vless","settings":{"address":"h.example","port":443,"id":"` + id + `","encryption":"none","multiplex":{"xudpMaxInnerConns":8}}}`,
		},
		{
			"flat settings win over a leftover list",
			`{"protocol":"socks","settings":{"address":"a.example","port":1,"servers":[{"address":"b.example","port":2}]}}`,
			`{"protocol":"socks","settings":{"address":"a.example","port":1}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildOutboundFile(t, tc.legacy)
			if err != nil {
				t.Fatal(err)
			}
			want, err := buildOutboundFile(t, tc.current)
			if err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(got, want) {
				t.Fatalf("got  %v\nwant %v", got, want)
			}
		})
	}
}

func TestInvalidLegacyOutboundsAreRejected(t *testing.T) {
	for _, entry := range []string{
		`{"protocol":"socks","settings":{"servers":[]}}`,
		`{"protocol":"socks","settings":{"servers":[{"address":"a","port":1},{"address":"b","port":1}]}}`,
		`{"protocol":"http","settings":{"servers":[{"address":"a","port":1,"users":[{"user":"a"},{"user":"b"}]}]}}`,
		`{"protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[]}]}}`,
		`{"protocol":"trojan","settings":{"port":1,"password":"p"},"streamSettings":{"security":"tls"}}`,
	} {
		if _, err := buildOutboundFile(t, entry); err == nil {
			t.Errorf("accepted %s", entry)
		} else if strings.Contains(err.Error(), "panic") {
			t.Errorf("%s: %v", entry, err)
		}
	}
}
