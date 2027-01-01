package dispatcher

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

// muxCoolHost is the destination a client asks for to open a Mux.Cool session.
const muxCoolHost = "v1.mux.cool"

// muxStreamKey marks the streams inside a sing-mux or Mux.Cool session.
type muxStreamKey struct{}

// servesMuxCool reports whether the dispatcher has to run the Mux.Cool server
// for dest. VLESS and VMess run their own. Xray v26.12.31 dropped it for every
// other inbound, yet released clients still offer "mux" for Trojan and
// Shadowsocks.
func servesMuxCool(ctx context.Context, dest net.Destination) bool {
	if dest.Network != net.Network_TCP || dest.Address == nil ||
		!dest.Address.Family().IsDomain() || dest.Address.Domain() != muxCoolHost {
		return false
	}
	if _, nested := ctx.Value(muxStreamKey{}).(bool); nested {
		return false
	}
	inbound := session.InboundFromContext(ctx)
	return inbound != nil && inbound.User != nil && inbound.Name != "vless" && inbound.Name != "vmess"
}

func (d *DefaultDispatcher) dispatchMuxCool(ctx context.Context) *buf.Link {
	opts := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opts...)
	downlinkReader, downlinkWriter := pipe.New(opts...)
	go d.serveMuxCool(ctx, &buf.Link{Reader: uplinkReader, Writer: downlinkWriter})
	return &buf.Link{Reader: downlinkReader, Writer: uplinkWriter}
}

// serveMuxCool blocks until the session ends. Like sing-mux, the carrier is
// neither counted nor limited: every stream is dispatched on its own.
func (d *DefaultDispatcher) serveMuxCool(ctx context.Context, link *buf.Link) {
	inbound := *session.InboundFromContext(ctx)
	// The carrier holds every stream, so none of them may splice it.
	inbound.Conn = nil
	inbound.Timer = nil
	inbound.CanSpliceCopy = 3
	content := new(session.Content)
	if parent := session.ContentFromContext(ctx); parent != nil {
		content.SniffingRequest = parent.SniffingRequest
	}
	ctx = session.ContextWithInbound(ctx, &inbound)
	ctx = session.ContextWithContent(ctx, content)
	ctx = context.WithValue(ctx, muxStreamKey{}, true)
	worker := multiplex.NewServerWorker(ctx, d.DispatchLink, link)
	<-worker.WaitClosed()
	if err := worker.Err(); err != nil {
		errors.LogInfoInner(ctx, err, "Mux.Cool session ended")
	}
	common.Interrupt(link.Writer)
	common.Interrupt(link.Reader)
}
