package dispatcher

//go:generate go run github.com/xtls/xray-core/common/errors/errorgen

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Designdocs/N2X/common/counter"
	"github.com/Designdocs/N2X/common/rate"
	"github.com/Designdocs/N2X/limiter"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

var errSniffingTimeout = errors.New("timeout on sniffing")

type domainCounterKey struct{}

func domainContext(ctx context.Context) context.Context {
	inbound := session.InboundFromContext(ctx)
	if inbound != nil && inbound.User != nil {
		if l, err := limiter.GetLimiter(inbound.Tag); err == nil && l.DomainUsage.Load() != nil {
			return context.WithValue(ctx, domainCounterKey{}, new(counter.DomainCounter))
		}
	}
	return ctx
}

type cachedReader struct {
	sync.Mutex
	reader buf.TimeoutReader
	cache  buf.MultiBuffer
}

// nativeReader is a reader with its own timeout and interruption, such as an
// XUDP flow of the VLESS Mux server.
type nativeReader interface {
	buf.TimeoutReader
	common.Interruptible
	SetUplinkCounter(stats.Counter)
}

func timeoutReader(reader buf.Reader) buf.TimeoutReader {
	if native, ok := reader.(nativeReader); ok {
		// CounterReader accounts for this traffic.
		native.SetUplinkCounter(nil)
		return native
	}
	return &buf.TimeoutWrapperReader{Reader: reader}
}

func (r *cachedReader) Cache(b *buf.Buffer, deadline time.Duration) error {
	mb, err := r.reader.ReadMultiBufferTimeout(deadline)
	if err != nil {
		return err
	}
	r.Lock()
	if !mb.IsEmpty() {
		r.cache, _ = buf.MergeMulti(r.cache, mb)
	}
	b.Clear()
	rawBytes := b.Extend(min(r.cache.Len(), b.Cap()))
	n := r.cache.Copy(rawBytes)
	b.Resize(0, int32(n))
	r.Unlock()
	return nil
}

func (r *cachedReader) readInternal() buf.MultiBuffer {
	r.Lock()
	defer r.Unlock()

	if r.cache != nil && !r.cache.IsEmpty() {
		mb := r.cache
		r.cache = nil
		return mb
	}

	return nil
}

func (r *cachedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBuffer()
}

func (r *cachedReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBufferTimeout(timeout)
}

func (r *cachedReader) Interrupt() {
	r.Lock()
	if r.cache != nil {
		r.cache = buf.ReleaseMulti(r.cache)
	}
	r.Unlock()
	common.Interrupt(r.reader)
}

var _ core.Dispatcher = (*DefaultDispatcher)(nil)

// DefaultDispatcher is a default implementation of Dispatcher.
type DefaultDispatcher struct {
	ohm          outbound.Manager
	router       *router.Router
	policy       *policy.Instance
	stats        *stats.Instance
	fdns         dns.FakeDNSEngine
	Counter      sync.Map
	LinkManagers sync.Map // map[string]*LinkManager
	singMux      sync.Map // map[inbound tag]SingMuxOptions
}

// Init implements core.Dispatcher.
func (d *DefaultDispatcher) Init(om outbound.Manager, router *router.Router, pm *policy.Instance, sm *stats.Instance, fakeDNS dns.FakeDNSEngine) {
	d.ohm = om
	d.router = router
	d.policy = pm
	d.stats = sm
	d.fdns = fakeDNS
}

// Start implements common.Runnable.
func (*DefaultDispatcher) Start() error {
	return nil
}

// Close implements common.Closable.
func (*DefaultDispatcher) Close() error { return nil }

// disableSplice only writes when needed: the streams of a Mux session share
// one inbound that already rules splicing out.
func disableSplice(inbound *session.Inbound) {
	if inbound.CanSpliceCopy != 3 {
		inbound.CanSpliceCopy = 3
	}
}

func (d *DefaultDispatcher) getLink(ctx context.Context, network net.Network) (*buf.Link, *buf.Link, *limiter.Limiter, error) {
	sessionInbound := session.InboundFromContext(ctx)
	if sessionInbound != nil && sessionInbound.Name == "anytls" {
		// Native AnyTLS does not attach its user buffer policy to the dispatch context.
		ctx = policy.ContextWithBufferPolicy(ctx, d.streamPolicy(ctx).Buffer)
	}
	opt := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opt...)
	downlinkReader, downlinkWriter := pipe.New(opt...)

	inboundLink := &buf.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}

	outboundLink := &buf.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	var limit *limiter.Limiter
	var err error
	if user != nil && len(user.Email) > 0 {
		limit, err = limiter.GetLimiter(sessionInbound.Tag)
		if err != nil {
			errors.LogInfo(ctx, "get limiter ", sessionInbound.Tag, " error: ", err)
			common.Close(outboundLink.Writer)
			common.Close(inboundLink.Writer)
			common.Interrupt(outboundLink.Reader)
			common.Interrupt(inboundLink.Reader)
			return nil, nil, nil, errors.New("get limiter ", sessionInbound.Tag, " error: ", err)
		}
		// Speed Limit and Device Limit
		w, reject := limit.CheckLimit(user.Email,
			sessionInbound.Source.Address.IP().String(),
			network == net.Network_TCP,
			sessionInbound.Source.Network == net.Network_TCP)
		if reject {
			errors.LogInfo(ctx, "Limited ", user.Email, " by conn or ip")
			common.Close(outboundLink.Writer)
			common.Close(inboundLink.Writer)
			common.Interrupt(outboundLink.Reader)
			common.Interrupt(inboundLink.Reader)
			return nil, nil, nil, errors.New("Limited ", user.Email, " by conn or ip")
		}
		var lm *LinkManager
		if lmloaded, ok := d.LinkManagers.Load(user.Email); !ok {
			lm = &LinkManager{
				links: make(map[*ManagedWriter]buf.Reader),
			}
			d.LinkManagers.Store(user.Email, lm)
		} else {
			lm = lmloaded.(*LinkManager)
		}
		managedWriter := &ManagedWriter{
			writer:  downlinkWriter,
			manager: lm,
		}
		// Uplink EOF is only a half-close; downloads may still be active.
		managedWriter.trackOnline(ctx, limit, user.Email, sessionInbound.Source.Address.IP().String())
		lm.AddLink(managedWriter, outboundLink.Reader)
		outboundLink.Writer = managedWriter
		if w != nil {
			disableSplice(sessionInbound)
			inboundLink.Writer = rate.NewRateLimitWriter(inboundLink.Writer, w, ctx)
			outboundLink.Writer = rate.NewRateLimitWriter(outboundLink.Writer, w, ctx)
		}
		domain, _ := ctx.Value(domainCounterKey{}).(*counter.DomainCounter)
		ts := d.trafficCounterFor(sessionInbound.Tag).GetCounter(user.Email)
		upcounter := &counter.XrayTrafficCounter{V: &ts.UpCounter, Domain: domain}
		downcounter := &counter.XrayTrafficCounter{V: &ts.DownCounter, Domain: domain}
		inboundLink.Writer = &buf.SizeStatWriter{
			Counter: upcounter,
			Writer:  inboundLink.Writer,
		}
		outboundLink.Writer = &buf.SizeStatWriter{
			Counter: downcounter,
			Writer:  outboundLink.Writer,
		}
	}

	return inboundLink, outboundLink, limit, nil
}

func (d *DefaultDispatcher) shouldOverride(ctx context.Context, result SniffResult, request session.SniffingRequest, destination net.Destination) bool {
	domain := result.Domain()
	if domain == "" {
		return false
	}
	if request.ExcludeForDomain != nil && request.ExcludeForDomain.MatchAny(strings.ToLower(domain)) {
		return false
	}
	if request.ExcludeForIP != nil && destination.Address.Family().IsIP() && request.ExcludeForIP.Match(destination.Address.IP()) {
		return false
	}
	protocolString := result.Protocol()
	if resComp, ok := result.(SnifferResultComposite); ok {
		protocolString = resComp.ProtocolForDomainResult()
	}
	for _, p := range request.OverrideDestinationForProtocol {
		if strings.HasPrefix(protocolString, p) || strings.HasPrefix(p, protocolString) {
			return true
		}
		if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && protocolString != "bittorrent" && p == "fakedns" &&
			fkr0.IsIPInIPPool(destination.Address) {
			errors.LogInfo(ctx, "Using sniffer ", protocolString, " since the fake DNS missed")
			return true
		}
		if resultSubset, ok := result.(SnifferIsProtoSubsetOf); ok {
			if resultSubset.IsProtoSubsetOf(p) {
				return true
			}
		}
	}

	return false
}

// Dispatch implements routing.Dispatcher.
func (d *DefaultDispatcher) Dispatch(ctx context.Context, destination net.Destination) (*buf.Link, error) {
	if !destination.IsValid() {
		panic("Dispatcher: Invalid destination.")
	}
	if isSingMuxDestination(destination) {
		return d.dispatchSingMux(ctx)
	}
	if servesMuxCool(ctx, destination) {
		return d.dispatchMuxCool(ctx), nil
	}
	ob := session.OutboundFromContext(ctx)
	if ob == nil {
		ob = new(session.Outbound)
		ctx = session.ContextWithOutbound(ctx, ob)
	}
	ctx = domainContext(ctx)
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}
	sniffingRequest := content.SniffingRequest
	inbound, outbound, l, err := d.getLink(ctx, destination.Network)
	if err != nil {
		return nil, err
	}
	if !sniffingRequest.Enabled {
		go d.routedDispatch(ctx, outbound, destination, l, "")
	} else {
		go func() {
			cReader := &cachedReader{
				reader: outbound.Reader.(*pipe.Reader),
			}
			outbound.Reader = cReader
			result, err := d.sniff(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network)
			if err == nil {
				content.Protocol = result.Protocol()
			}
			if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
				domain := result.Domain()
				errors.LogInfo(ctx, "sniffed domain: ", domain)
				destination.Address = net.ParseAddress(domain)
				protocol := result.Protocol()
				if resComp, ok := result.(SnifferResultComposite); ok {
					protocol = resComp.ProtocolForDomainResult()
				}
				isFakeIP := false
				if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && ob.Target.Address.Family().IsIP() && fkr0.IsIPInIPPool(ob.Target.Address) {
					isFakeIP = true
				}
				if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
					ob.RouteTarget = destination
				} else {
					ob.Target = destination
				}
			}
			d.routedDispatch(ctx, outbound, destination, l, content.Protocol)
		}()
	}
	return inbound, nil
}

// DispatchLink implements routing.Dispatcher.
func (d *DefaultDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *buf.Link) error {
	if !destination.IsValid() {
		return errors.New("Dispatcher: Invalid destination.")
	}
	if isSingMuxDestination(destination) {
		return d.dispatchSingMuxLink(ctx, outbound)
	}
	if servesMuxCool(ctx, destination) {
		d.serveMuxCool(ctx, outbound)
		return nil
	}
	ob := session.OutboundFromContext(ctx)
	if ob == nil {
		ob = new(session.Outbound)
		ctx = session.ContextWithOutbound(ctx, ob)
	}
	ctx = domainContext(ctx)
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}

	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	var limit *limiter.Limiter
	var err error
	if user != nil && len(user.Email) > 0 {
		limit, err = limiter.GetLimiter(sessionInbound.Tag)
		if err != nil {
			errors.LogInfo(ctx, "get limiter ", sessionInbound.Tag, " error: ", err)
			common.Close(outbound.Writer)
			common.Interrupt(outbound.Reader)
			return errors.New("get limiter ", sessionInbound.Tag, " error: ", err)
		}
		// Speed Limit and Device Limit
		w, reject := limit.CheckLimit(user.Email,
			sessionInbound.Source.Address.IP().String(),
			destination.Network == net.Network_TCP,
			sessionInbound.Source.Network == net.Network_TCP)
		if reject {
			errors.LogInfo(ctx, "Limited ", user.Email, " by conn or ip")
			common.Close(outbound.Writer)
			common.Interrupt(outbound.Reader)
			return errors.New("Limited ", user.Email, " by conn or ip")
		}
		var lm *LinkManager
		if lmloaded, ok := d.LinkManagers.Load(user.Email); !ok {
			lm = &LinkManager{
				links: make(map[*ManagedWriter]buf.Reader),
			}
			d.LinkManagers.Store(user.Email, lm)
		} else {
			lm = lmloaded.(*LinkManager)
		}
		managedWriter := &ManagedWriter{
			writer:  outbound.Writer,
			manager: lm,
		}
		managedWriter.trackOnline(ctx, limit, user.Email, sessionInbound.Source.Address.IP().String())
		outbound.Writer = managedWriter
		if w != nil {
			disableSplice(sessionInbound)
			outbound.Writer = rate.NewRateLimitWriter(outbound.Writer, w, ctx)
		}
		domain, _ := ctx.Value(domainCounterKey{}).(*counter.DomainCounter)
		ts := d.trafficCounterFor(sessionInbound.Tag).GetCounter(user.Email)
		downcounter := &counter.XrayTrafficCounter{V: &ts.DownCounter, Domain: domain}
		outbound.Reader = &CounterReader{
			Reader:  timeoutReader(outbound.Reader),
			Counter: &ts.UpCounter, Domain: domain,
			Limiter: w,
			Context: ctx,
		}
		lm.AddLink(managedWriter, outbound.Reader)
		outbound.Writer = &buf.SizeStatWriter{
			Counter: downcounter,
			Writer:  outbound.Writer,
		}
	}

	if _, ok := outbound.Reader.(buf.TimeoutReader); !ok {
		outbound.Reader = timeoutReader(outbound.Reader)
	}
	sniffingRequest := content.SniffingRequest
	if !sniffingRequest.Enabled {
		d.routedDispatch(ctx, outbound, destination, limit, "")
	} else {
		cReader := &cachedReader{
			reader: outbound.Reader.(buf.TimeoutReader),
		}
		outbound.Reader = cReader
		result, err := d.sniff(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network)
		if err == nil {
			content.Protocol = result.Protocol()
		}
		if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
			domain := result.Domain()
			errors.LogInfo(ctx, "sniffed domain: ", domain)
			destination.Address = net.ParseAddress(domain)
			protocol := result.Protocol()
			if resComp, ok := result.(SnifferResultComposite); ok {
				protocol = resComp.ProtocolForDomainResult()
			}
			isFakeIP := false
			if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
				isFakeIP = true
			}
			if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
				ob.RouteTarget = destination
			} else {
				ob.Target = destination
			}
		}
		d.routedDispatch(ctx, outbound, destination, limit, content.Protocol)
	}

	return nil
}

func (d *DefaultDispatcher) sniff(ctx context.Context, cReader *cachedReader, metadataOnly bool, network net.Network) (SniffResult, error) {
	payload := buf.NewWithSize(32767)
	defer payload.Release()

	sniffer := NewSniffer(d.fdns)

	metaresult, metadataErr := sniffer.SniffMetadata(ctx)

	if metadataOnly {
		return metaresult, metadataErr
	}

	contentResult, contentErr := func() (SniffResult, error) {
		cacheDeadline := 200 * time.Millisecond
		totalAttempt := 0
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
				cachingStartingTimeStamp := time.Now()
				err := cReader.Cache(payload, cacheDeadline)
				if err != nil {
					return nil, err
				}
				cachingTimeElapsed := time.Since(cachingStartingTimeStamp)
				cacheDeadline -= cachingTimeElapsed

				if !payload.IsEmpty() {
					result, err := sniffer.Sniff(ctx, payload.Bytes(), network)
					switch err {
					case common.ErrNoClue: // No Clue: protocol not matches, and sniffer cannot determine whether there will be a match or not
						totalAttempt++
					case protocol.ErrProtoNeedMoreData: // Protocol Need More Data: protocol matches, but need more data to complete sniffing
						// in this case, do not add totalAttempt(allow to read until timeout)
					default:
						return result, err
					}
				} else {
					totalAttempt++
				}
				if totalAttempt >= 2 || cacheDeadline <= 0 {
					return nil, errSniffingTimeout
				}
			}
		}
	}()
	if contentErr != nil && metadataErr == nil {
		return metaresult, nil
	}
	if contentErr == nil && metadataErr == nil {
		return CompositeResult(metaresult, contentResult), nil
	}
	return contentResult, contentErr
}

func (d *DefaultDispatcher) routedDispatch(ctx context.Context, link *buf.Link, destination net.Destination, l *limiter.Limiter, protocol string) {
	ob := session.OutboundFromContext(ctx)

	sessionInbound := session.InboundFromContext(ctx)
	if sessionInbound.User != nil {
		if l == nil {
			var err error
			l, err = limiter.GetLimiter(sessionInbound.Tag)
			if err != nil {
				errors.LogError(ctx, "get limiter ", sessionInbound.Tag, " error: ", err)
			}
		}
		if l != nil {
			var destStr string
			if destination.Address.Family().IsDomain() {
				destStr = destination.Address.Domain()
			} else {
				destStr = destination.Address.IP().String()
			}
			if l.CheckDomainRule(destStr) {
				errors.LogError(ctx, fmt.Sprintf(
					"User %s access domain %s reject by rule",
					sessionInbound.User.Email,
					destStr))
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if len(protocol) != 0 {
				if l.CheckProtocolRule(protocol) {
					errors.LogError(ctx, fmt.Sprintf(
						"User %s access protocol %s reject by rule",
						sessionInbound.User.Email,
						protocol))
					common.Close(link.Writer)
					common.Interrupt(link.Reader)
					return
				}
			}
		}
	}

	var handler outbound.Handler

	routingLink := router.ContextFromSession(ctx)
	inTag := routingLink.InboundTag
	isPickRoute := 0
	if forcedOutboundTag := session.GetForcedOutboundTagFromContext(ctx); forcedOutboundTag != "" {
		ctx = session.SetForcedOutboundTagToContext(ctx, "")
		if h := d.ohm.GetHandler(forcedOutboundTag); h != nil {
			isPickRoute = 1
			errors.LogInfo(ctx, "taking platform initialized detour [", forcedOutboundTag, "] for [", destination, "]")
			handler = h
		} else {
			errors.LogError(ctx, "non existing tag for platform initialized detour: ", forcedOutboundTag)
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
			return
		}
	} else if d.router != nil {
		if route, err := d.router.PickRoute(routingLink); err == nil {
			outTag := route.OutboundTag
			if h := d.ohm.GetHandler(outTag); h != nil {
				isPickRoute = 2
				if route.RuleTag == "" {
					errors.LogInfo(ctx, "taking detour [", outTag, "] for [", destination, "]")
				} else {
					errors.LogInfo(ctx, "Hit route rule: [", route.RuleTag, "] so taking detour [", outTag, "] for [", destination, "]")
				}
				handler = h
			} else {
				errors.LogWarning(ctx, "non existing outTag: ", outTag)
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return // DO NOT CHANGE: the traffic shouldn't be processed by default outbound if the specified outbound tag doesn't exist (yet), e.g., VLESS Reverse Proxy
			}
		} else {
			if err != common.ErrNoClue {
				errors.LogErrorInner(ctx, err, "failed to pick route for ", destination)
			}
			errors.LogInfo(ctx, "default route for ", destination)
		}
	}

	if handler == nil {
		handler = d.ohm.GetDefaultHandler()
	}

	if handler == nil {
		errors.LogInfo(ctx, "default outbound handler not exist")
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}

	ob.Tag = handler.Tag()
	if accessMessage := log.AccessMessageFromContext(ctx); accessMessage != nil {
		if tag := handler.Tag(); tag != "" {
			if inTag == "" {
				accessMessage.Detour = tag
			} else if isPickRoute == 1 {
				accessMessage.Detour = inTag + " ==> " + tag
			} else if isPickRoute == 2 {
				accessMessage.Detour = inTag + " -> " + tag
			} else {
				accessMessage.Detour = inTag + " >> " + tag
			}
		}
		log.Record(accessMessage)
	}

	if domain, _ := ctx.Value(domainCounterKey{}).(*counter.DomainCounter); domain != nil && l != nil && sessionInbound != nil && sessionInbound.User != nil {
		host := ""
		if destination.Address.Family().IsDomain() {
			host = destination.Address.Domain()
		}
		if f, release := l.TrackDomain(sessionInbound.User.Email, host); f != nil {
			domain.Bind(f)
			defer release()
		}
	}
	handler.Dispatch(ctx, link)
}

// Concurrent streams must share one node counter from their first byte.
func (d *DefaultDispatcher) trafficCounterFor(tag string) *counter.TrafficCounter {
	if existing, ok := d.Counter.Load(tag); ok {
		return existing.(*counter.TrafficCounter)
	}
	actual, _ := d.Counter.LoadOrStore(tag, counter.NewTrafficCounter())
	return actual.(*counter.TrafficCounter)
}
