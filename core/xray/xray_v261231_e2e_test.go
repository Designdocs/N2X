package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Designdocs/N2X/api/panel"
	"github.com/Designdocs/N2X/conf"
	vCore "github.com/Designdocs/N2X/core"
	"github.com/Designdocs/N2X/limiter"
	xnet "github.com/xtls/xray-core/common/net"
	xcore "github.com/xtls/xray-core/core"
	xconf "github.com/xtls/xray-core/infra/conf"
)

// startVLESSNode runs one VLESS node with the given outbound and route files.
func startVLESSNode(t *testing.T, node *panel.VAllssNode, outbounds, route string) (*Xray, int) {
	t.Helper()
	initLimiterOnce.Do(limiter.Init)
	dir := t.TempDir()
	config := conf.NewXrayConfig()
	config.OutboundConfigPath = filepath.Join(dir, "outbound.json")
	if err := os.WriteFile(config.OutboundConfigPath, []byte(outbounds), 0o600); err != nil {
		t.Fatal(err)
	}
	if route != "" {
		config.RouteConfigPath = filepath.Join(dir, "route.json")
		if err := os.WriteFile(config.RouteConfigPath, []byte(route), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	instance, err := New(&conf.CoreConfig{XrayConfig: config})
	if err != nil {
		t.Fatal(err)
	}
	x := instance.(*Xray)
	if err := x.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = x.Close() })
	port := freeLoopbackPort(t)
	info := &panel.NodeInfo{Type: "vless", Common: &panel.CommonNode{ServerPort: port}, VAllss: node}
	if err := x.AddNode(t.Name(), info, &conf.Options{ListenIP: "127.0.0.1", XrayOptions: conf.NewXrayOptions()}); err != nil {
		t.Fatal(err)
	}
	users := []panel.UserInfo{{Id: 101, Uuid: singMuxTestPassword}}
	limiter.AddLimiter(t.Name(), &conf.LimitConfig{}, users, nil)
	t.Cleanup(func() { limiter.DeleteLimiter(t.Name()) })
	if _, err := x.AddUsers(&vCore.AddUsersParams{Tag: t.Name(), NodeInfo: info, Users: users}); err != nil {
		t.Fatal(err)
	}
	return x, port
}

// vlessEncryptionPair returns matching "decryption" and "encryption" strings.
func vlessEncryptionPair(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	return "mlkem768x25519plus.native.600s." + encode(key.Bytes()), "mlkem768x25519plus.native.0rtt." + encode(key.PublicKey().Bytes())
}

func echoThroughVLESS(t *testing.T, port int, id, encryption, stream, target string) error {
	t.Helper()
	var config xconf.Config
	raw := fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":%q},"streamSettings":%s}]}`, port, id, encryption, stream)
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	client, err := xcore.New(built)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	destination, err := xnet.ParseDestination("tcp:" + target)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := xcore.Dial(ctx, client, destination)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if string(reply) != "ping" {
		return fmt.Errorf("unexpected reply %q", reply)
	}
	return nil
}

func checkUserBilled(t *testing.T, x *Xray, uid int, upload, download int64) {
	t.Helper()
	traffic, err := x.GetUserTrafficSlice(t.Name(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range traffic {
		if entry.UID == uid && entry.Upload == upload && entry.Download == download {
			return
		}
	}
	t.Fatalf("traffic was not billed to user %d: %+v", uid, traffic)
}

// The 7th and 8th byte of the UUID a client sends select the route. They must
// reach the router through the N2X dispatcher, and not change who is billed.
func TestVLESSRouteSelectsOutbound(t *testing.T) {
	x, port := startVLESSNode(t, &panel.VAllssNode{Network: "tcp"},
		`[{"protocol":"blackhole","tag":"block"},{"protocol":"freedom","tag":"direct","settings":{"finalRules":[{"action":"allow"}]}}]`,
		`{"rules":[{"vlessRoute":"443","outboundTag":"direct"}]}`)
	target := startTCPEcho(t)
	if err := echoThroughVLESS(t, port, singMuxTestPassword, "none", `{"network":"tcp"}`, target); err == nil {
		t.Fatal("a client without the route number skipped the default outbound")
	}
	routed := singMuxTestPassword[:14] + "01bb" + singMuxTestPassword[18:]
	if err := echoThroughVLESS(t, port, routed, "none", `{"network":"tcp"}`, target); err != nil {
		t.Fatal(err)
	}
	// The blocked request counts as upload as well.
	checkUserBilled(t, x, 101, 8, 4)
}

func TestXDriveNodeServesVLESS(t *testing.T) {
	decryption, encryption := vlessEncryptionPair(t)
	settings := fmt.Sprintf(`{"service":"local","endpoint":%q}`, t.TempDir())
	x, port := startVLESSNode(t, &panel.VAllssNode{Network: "xdrive", Decryption: decryption, NetworkSettings: json.RawMessage(settings)},
		`[{"protocol":"freedom","tag":"direct","settings":{"finalRules":[{"action":"allow"}]}}]`, "")
	if err := echoThroughVLESS(t, port, singMuxTestPassword, encryption, `{"network":"xdrive","xdriveSettings":`+settings+`}`, startTCPEcho(t)); err != nil {
		t.Fatal(err)
	}
	checkUserBilled(t, x, 101, 4, 4)
}

func TestXDriveNodeAcceptsDatabaseServices(t *testing.T) {
	decryption, _ := vlessEncryptionPair(t)
	for _, tc := range []struct {
		endpoint, secrets string
		security          int
		valid             bool
	}{
		{"mysql://db.example.org/mydb/objects", `["u","p"]`, panel.Tls, true},
		{"postgres://db.example.org/mydb/objects", `["u","p"]`, panel.Tls, true},
		{"redis://db.example.org/0", `["p"]`, panel.None, true},
		{"mysql://db.example.org/mydb/objects", `["u","p"]`, panel.Reality, false},
		{"mysql://db.example.org/mydb/objects", `[]`, panel.Tls, false},
	} {
		info := &panel.NodeInfo{
			Type: "vless", Security: tc.security, Common: &panel.CommonNode{ServerPort: 443},
			VAllss: &panel.VAllssNode{
				Tls: tc.security, Network: "xdrive", Decryption: decryption,
				NetworkSettings: json.RawMessage(fmt.Sprintf(`{"service":"db","endpoint":%q,"secrets":%s}`, tc.endpoint, tc.secrets)),
			},
		}
		// No certificate is configured: the node is the TLS client here.
		_, err := buildInbound(&conf.Options{ListenIP: net.IPv4zero.String(), XrayOptions: conf.NewXrayOptions(), CertConfig: &conf.CertConfig{CertMode: "none"}}, info, "db")
		if (err == nil) != tc.valid {
			t.Errorf("%s security=%d: error = %v, want valid = %v", tc.endpoint, tc.security, err, tc.valid)
		}
	}
}
