package xray

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

// Released Xray clients offer "mux" for Trojan. The core no longer serves it
// there, so N2X has to, with every stream billed to the authenticated user.
func TestTrojanNodeServesMuxCoolClients(t *testing.T) {
	tag := t.Name()
	core, address := startTrojanNode(t, tag, nil, 0)
	tcpEcho, udpEcho := startTCPEcho(t), startUDPEcho(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := (trojanDialer{address, singMuxTestPassword}).DialContext(ctx, "tcp", M.Socksaddr{Fqdn: "v1.mux.cool", Port: 9527})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	worker := multiplex.NewClientWorker(ctx, buf.Link{Reader: buf.NewReader(conn), Writer: buf.NewWriter(conn)}, multiplex.ClientStrategy{})
	admit := func(ctx context.Context, s *multiplex.Session) error {
		if !worker.TryAdmit(ctx, s) {
			return io.ErrClosedPipe
		}
		return nil
	}
	echo := func(target string, payload []byte) {
		t.Helper()
		destination, err := xnet.ParseDestination(target)
		if err != nil {
			t.Fatal(err)
		}
		streamCtx, stop := context.WithCancel(session.ContextWithOutbound(ctx, &session.Outbound{Target: destination}))
		defer stop()
		upReader, upWriter := pipe.New()
		downReader, downWriter := pipe.New()
		defer common.Interrupt(downReader)
		go func() { _ = multiplex.Dispatch(streamCtx, &buf.Link{Reader: upReader, Writer: downWriter}, admit) }()
		if err := upWriter.WriteMultiBuffer(buf.MergeBytes(nil, payload)); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 0, len(payload))
		for len(reply) < len(payload) {
			mb, err := downReader.ReadMultiBufferTimeout(5 * time.Second)
			if err != nil {
				t.Fatalf("%s: %v after %d bytes", target, err, len(reply))
			}
			for _, b := range mb {
				reply = append(reply, b.Bytes()...)
			}
			buf.ReleaseMulti(mb)
		}
		if !bytes.Equal(reply, payload) {
			t.Fatalf("%s: echo body changed", target)
		}
	}
	stream, datagram := bytes.Repeat([]byte("mux"), 20000), []byte("datagram")
	echo("tcp:"+tcpEcho, stream)
	echo("udp:"+udpEcho, datagram)
	echo("tcp:"+tcpEcho, stream)

	want := int64(2*len(stream) + len(datagram))
	var up, down int64
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && (up < want || down < want); time.Sleep(10 * time.Millisecond) {
		traffic, err := core.GetUserTrafficSlice(tag, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range traffic {
			up += entry.Upload
			down += entry.Download
		}
	}
	if up != want || down != want {
		t.Fatalf("billed %d/%d bytes, want %d", up, down, want)
	}
}

func TestTrojanNodeRejectsUnauthenticatedMuxCool(t *testing.T) {
	_, address := startTrojanNode(t, t.Name(), nil, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := (trojanDialer{address, "not-a-user"}).DialContext(ctx, "tcp", M.Socksaddr{Fqdn: "v1.mux.cool", Port: 9527})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	if n, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatalf("an unauthenticated Mux.Cool session got %d bytes", n)
	}
}
