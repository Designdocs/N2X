package panel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"encoding/json"

	"github.com/Designdocs/N2X/common/jsonutil"
	"github.com/Designdocs/N2X/conf"
)

// Security type
const (
	None    = 0
	Tls     = 1
	Reality = 2
)

// securityFromTLS maps the panel's tls field onto a node security for the
// protocols that are always wrapped in TLS (trojan, anytls).
//
// Panels omit the field entirely on an ordinary TLS node, so anything other
// than an explicit REALITY selection keeps the historical TLS default —
// reading a missing field as "none" would silently drop TLS on every node
// already deployed.
func securityFromTLS(tls int) int {
	if tls == Reality {
		return Reality
	}
	return Tls
}

type NodeInfo struct {
	Id                   int
	Type                 string
	Security             int
	PushInterval         time.Duration
	PullInterval         time.Duration
	DynamicSpeedLimit    *conf.NodeDynamicSpeedPolicy
	DynamicSpeedCommands []conf.DynamicSpeedCommand
	// DeviceLimitTolerance is the panel-configured device-limit headroom
	// applied by the limiter on top of each user's device_limit.
	DeviceLimitTolerance int
	// DeviceLimitIgnoredIPs is the panel's operator ignore list (relay
	// exits, probes) as CIDR strings; those addresses never occupy a
	// device slot. Hostnames are resolved panel-side, never here.
	DeviceLimitIgnoredIPs []string
	// DeviceLimitCDNDisabled names the built-in CDN providers the panel
	// operator switched off; their edges count as devices again.
	DeviceLimitCDNDisabled []string
	RawDNS                 RawDNS
	Rules                  Rules

	// origin
	VAllss      *VAllssNode
	AnyTls      *AnyTlsNode
	ArtX        *ArtXNode
	Shadowsocks *ShadowsocksNode
	Trojan      *TrojanNode
	Tuic        *TuicNode
	Hysteria    *HysteriaNode
	Hysteria2   *Hysteria2Node
	ShadowTLS   *ShadowTLSNode
	Naive       *NaiveNode
	Snell       *SnellNode
	Common      *CommonNode
	CertConfig  *conf.CertConfig
}

type CommonNode struct {
	DynamicSpeedLimit    *conf.NodeDynamicSpeedPolicy `json:"dynamic_speed_limit"`
	DynamicSpeedCommands []conf.DynamicSpeedCommand   `json:"dynamic_speed_limit_commands"`
	DecoyFallback        *bool                        `json:"decoy_fallback,omitempty"`
	Multiplex            *MultiplexSettings           `json:"multiplex,omitempty"`
	Host                 string                       `json:"host"`
	ServerPort           int                          `json:"server_port"`
	ServerName           string                       `json:"server_name"`
	Routes               []Route                      `json:"routes"`
	BaseConfig           *BaseConfig                  `json:"base_config"`
	CertConfig           *conf.CertConfig             `json:"cert_config"`
}

// LocalCertConfig keeps filesystem and certificate issuance authority with the
// node operator. A panel-only TLS deployment must configure a local certificate
// before startup or reload instead of falling back to a cleartext listener.
func (n *NodeInfo) LocalCertConfig(options *conf.Options) (*conf.CertConfig, error) {
	var local *conf.CertConfig
	if options != nil {
		local = options.CertConfig
	}
	if n != nil && n.Security == Tls && n.CertConfig != nil &&
		n.CertConfig.CertMode != "" && n.CertConfig.CertMode != "none" &&
		(local == nil || local.CertMode == "" || local.CertMode == "none") {
		return nil, fmt.Errorf("panel-provided TLS certificate requires a local CertConfig")
	}
	return local, nil
}

type Route struct {
	Id          int         `json:"id"`
	Match       interface{} `json:"match"`
	Action      string      `json:"action"`
	ActionValue string      `json:"action_value"`
}

func (r Route) matchValues() ([]string, error) {
	switch value := r.Match.(type) {
	case string:
		return strings.Split(value, ","), nil
	case []string:
		return value, nil
	case []any:
		matches := make([]string, len(value))
		for i, item := range value {
			match, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("match[%d] must be a string", i)
			}
			matches[i] = match
		}
		return matches, nil
	default:
		return nil, fmt.Errorf("match must be a string or an array of strings")
	}
}

type BaseConfig struct {
	PushInterval any `json:"push_interval"`
	PullInterval any `json:"pull_interval"`
	// DeviceLimitTolerance is panel-configured headroom over each user's
	// device_limit, absorbing the transient double-count when a device
	// hops nodes or networks before its old alive entry expires.
	DeviceLimitTolerance any `json:"device_limit_tolerance"`
	// DeviceLimitIgnoredIPs carries the resolved operator ignore list as
	// CIDR strings. Older panels omit it.
	DeviceLimitIgnoredIPs any `json:"device_limit_ignored_ips"`
	// DeviceLimitCDNDisabled lists switched-off CDN provider names. Older
	// panels omit it.
	DeviceLimitCDNDisabled any `json:"device_limit_cdn_disabled"`
}

// VAllssNode is vmess and vless node info
type VAllssNode struct {
	CommonNode
	Tls                 int             `json:"tls"`
	TlsSettings         TlsSettings     `json:"tls_settings"`
	TlsSettingsBack     *TlsSettings    `json:"tlsSettings"`
	Network             string          `json:"network"`
	NetworkSettings     json.RawMessage `json:"network_settings"`
	NetworkSettingsBack json.RawMessage `json:"networkSettings"`
	Encryption          string          `json:"encryption"`
	EncryptionSettings  EncSettings     `json:"encryption_settings"`
	// Decryption is the ready-made inbound decryption string some panels
	// (Xboard style) send instead of Encryption + EncryptionSettings.
	Decryption string `json:"decryption"`
	ServerName string `json:"server_name"`

	// vless only
	Flow          string        `json:"flow"`
	RealityConfig RealityConfig `json:"-"`
}

type TlsSettings struct {
	ServerName    string       `json:"server_name"`
	AllowInsecure bool         `json:"allow_insecure"`
	Dest          string       `json:"dest"`
	ServerPort    string       `json:"server_port"`
	ShortId       string       `json:"short_id"`
	PrivateKey    string       `json:"private_key"`
	Mldsa65Seed   string       `json:"mldsa65Seed"`
	Xver          uint64       `json:"xver,string"`
	Ech           *ECHSettings `json:"ech"`
}

type ECHSettings struct {
	Enabled         bool   `json:"enabled"`
	Config          string `json:"config"`
	QueryServerName string `json:"query_server_name"`
	Key             string `json:"key"`
	KeyPath         string `json:"key_path"`
	ConfigPath      string `json:"config_path"`
}

type EncSettings struct {
	Mode          string `json:"mode"`
	Ticket        string `json:"ticket"`
	ServerPadding string `json:"server_padding"`
	PrivateKey    string `json:"private_key"`
}

type RealityConfig struct {
	Xver         uint64 `json:"Xver"`
	MinClientVer string `json:"MinClientVer"`
	MaxClientVer string `json:"MaxClientVer"`
	MaxTimeDiff  string `json:"MaxTimeDiff"`
}

type ShadowsocksNode struct {
	CommonNode
	Cipher    string `json:"cipher"`
	ServerKey string `json:"server_key"`
}

type TrojanNode struct {
	CommonNode
	Network         string          `json:"network"`
	NetworkSettings json.RawMessage `json:"networkSettings"`
	Tls             int             `json:"tls"`
	TlsSettings     TlsSettings     `json:"tls_settings"`
	TlsSettingsBack *TlsSettings    `json:"tlsSettings"`
	RealityConfig   RealityConfig   `json:"-"`
}

type AnyTlsNode struct {
	CommonNode
	Tls             int           `json:"tls"`
	TlsSettings     TlsSettings   `json:"tls_settings"`
	TlsSettingsBack *TlsSettings  `json:"tlsSettings"`
	PaddingScheme   []string      `json:"padding_scheme,omitempty"`
	RealityConfig   RealityConfig `json:"-"`
}

type TuicNode struct {
	CommonNode
	// Version is the TUIC generation the panel pinned the node to. sing-box
	// implements v5 only; zero means the panel did not say.
	Version           int          `json:"version"`
	CongestionControl string       `json:"congestion_control"`
	ZeroRTTHandshake  bool         `json:"zero_rtt_handshake"`
	AuthTimeout       Duration     `json:"auth_timeout"`
	Heartbeat         Duration     `json:"heartbeat"`
	TlsSettings       TlsSettings  `json:"tls_settings"`
	TlsSettingsBack   *TlsSettings `json:"tlsSettings"`
}

type HysteriaNode struct {
	CommonNode
	UpMbps      int        `json:"up_mbps"`
	DownMbps    int        `json:"down_mbps"`
	Obfs        string     `json:"obfs"`
	ServerPorts PortRanges `json:"server_ports"`

	// QUIC flow control and connection limits. Zero means the sing-box
	// default for that setting.
	ReceiveWindowConn   uint64 `json:"recv_window_conn"`
	ReceiveWindowClient uint64 `json:"recv_window_client"`
	MaxConnClient       int    `json:"max_conn_client"`
	DisableMTUDiscovery bool   `json:"disable_mtu_discovery"`

	TlsSettings     TlsSettings  `json:"tls_settings"`
	TlsSettingsBack *TlsSettings `json:"tlsSettings"`
}

// Duration is a panel-supplied duration. Panels send these either as a Go
// duration string ("10s") or as a bare number of seconds, so both decode.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(data []byte) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	switch v := value.(type) {
	case nil:
		*d = 0
	case float64:
		*d = Duration(float64(time.Second) * v)
	case string:
		if strings.TrimSpace(v) == "" {
			*d = 0
			return nil
		}
		parsed, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("%q is not a duration: %w", v, err)
		}
		*d = Duration(parsed)
	default:
		return fmt.Errorf("%v is not a duration", value)
	}
	return nil
}

// PortRanges lists the UDP port ranges a Hysteria node answers on in addition
// to its listen port — the server half of port hopping. Panels disagree on the
// shape they send it in, so a single string, a list, and bare numbers all
// decode into the same list of "from-to" entries.
type PortRanges []string

func (p *PortRanges) UnmarshalJSON(data []byte) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	switch v := value.(type) {
	case nil:
		*p = nil
	case string:
		*p = PortRanges{v}
	case float64:
		*p = PortRanges{strconv.FormatInt(int64(v), 10)}
	case []any:
		ranges := make(PortRanges, 0, len(v))
		for _, entry := range v {
			switch e := entry.(type) {
			case string:
				ranges = append(ranges, e)
			case float64:
				ranges = append(ranges, strconv.FormatInt(int64(e), 10))
			default:
				return fmt.Errorf("server_ports entry %v is not a port range", entry)
			}
		}
		*p = ranges
	default:
		return fmt.Errorf("server_ports %v is not a port range", value)
	}
	return nil
}

type Hysteria2Node struct {
	CommonNode
	IgnoreClientBandwidth bool       `json:"ignore_client_bandwidth"`
	UpMbps                int        `json:"up_mbps"`
	DownMbps              int        `json:"down_mbps"`
	ObfsType              string     `json:"obfs"`
	ObfsPassword          string     `json:"obfs-password"`
	ServerPorts           PortRanges `json:"server_ports"`

	// Masquerade is what the node answers plain HTTP/3 requests with, so a
	// prober sees a website rather than a proxy. It is passed to the core
	// untouched: sing-box accepts both a URL string ("https://example.com",
	// "file:///var/www") and the full object form.
	Masquerade json.RawMessage `json:"masquerade"`

	TlsSettings     TlsSettings  `json:"tls_settings"`
	TlsSettingsBack *TlsSettings `json:"tlsSettings"`
}

// ShadowTLSNode carries the panel-supplied ShadowTLS parameters.
//
// A ShadowTLS node is served as two chained sing-box inbounds: the public
// ShadowTLS listener performs the TLS camouflage handshake against a real
// upstream site, then hands the decrypted stream to an internal Shadowsocks
// inbound (the "detour") which owns per-user authentication and traffic
// accounting. The Cipher/ServerKey fields therefore configure that inner
// Shadowsocks layer, exactly as they would on a plain shadowsocks node.
type ShadowTLSNode struct {
	CommonNode
	Version     int                `json:"version"`
	Password    string             `json:"password"`
	Handshake   ShadowTLSHandshake `json:"handshake"`
	StrictMode  bool               `json:"strict_mode"`
	WildcardSNI string             `json:"wildcard_sni"`

	// HandshakeForServerName relays the camouflage handshake to a different
	// upstream per client SNI. Anything not listed uses Handshake.
	HandshakeForServerName map[string]ShadowTLSHandshake `json:"handshake_for_server_name"`

	// Inner Shadowsocks detour settings.
	Cipher    string `json:"cipher"`
	ServerKey string `json:"server_key"`
}

// ShadowTLSHandshake is the upstream server the ShadowTLS listener relays the
// camouflage handshake to. It must be a real TLS 1.3 site.
type ShadowTLSHandshake struct {
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
}

// NaiveNode carries the panel-supplied NaiveProxy parameters. Naive always
// requires TLS: it is an HTTP/2 (and optionally HTTP/3) CONNECT proxy whose
// cover traffic is indistinguishable from ordinary HTTPS.
type NaiveNode struct {
	CommonNode
	// Network restricts the listener to "tcp" (HTTP/2 only) or "udp"
	// (HTTP/3 only). Empty means both.
	Network         string       `json:"network"`
	TlsSettings     TlsSettings  `json:"tls_settings"`
	TlsSettingsBack *TlsSettings `json:"tlsSettings"`
}

const (
	SnellVersion      = 6
	SnellModeDefault  = "default"
	SnellModeUnshaped = "unshaped"
)

type SnellNode struct {
	CommonNode
	Version         int                   `json:"version"`
	PSK             string                `json:"psk"`
	Mode            string                `json:"mode,omitempty"`
	ShadowTLS       *SnellShadowTLS       `json:"shadowtls,omitempty"`
	WebsiteFallback *SnellWebsiteFallback `json:"website_fallback,omitempty"`
}

// SnellShadowTLS is present only when the panel enables the v3 outer layer.
type SnellShadowTLS struct {
	Password           string             `json:"password"`
	Handshake          ShadowTLSHandshake `json:"handshake"`
	FallbackServerName string             `json:"fallback_server_name,omitempty"`
}

const snellFallbackAddress = "127.0.0.1"

type SnellWebsiteFallback struct {
	ServerName string `json:"server_name"`
	ServerPort uint16 `json:"server_port"`
}

func (s SnellWebsiteFallback) Address() string {
	return net.JoinHostPort(snellFallbackAddress, strconv.Itoa(int(s.ServerPort)))
}

func (s *SnellNode) validateWebsiteFallback() error {
	if s.WebsiteFallback == nil {
		return nil
	}
	if s.ShadowTLS != nil {
		return fmt.Errorf("direct Snell website fallback requires ShadowTLS to be disabled")
	}
	if host := s.WebsiteFallback.ServerName; host == "" || strings.ContainsAny(host, " /?#@\\\t\r\n") {
		return fmt.Errorf("Snell website fallback requires a certificate hostname")
	}
	if s.WebsiteFallback.ServerPort == 0 {
		return fmt.Errorf("Snell website fallback port must be between 1 and 65535")
	}
	return nil
}

func (s *SnellShadowTLS) Validate() error {
	if strings.TrimSpace(s.Password) == "" {
		return fmt.Errorf("snell shadowtls requires a password")
	}
	host := s.Handshake.Server
	if host == "" || strings.ContainsAny(host, " /?#@\t\r\n") {
		return fmt.Errorf("snell shadowtls requires a handshake hostname")
	}
	if s.Handshake.ServerPort < 0 || s.Handshake.ServerPort > 65535 {
		return fmt.Errorf("snell shadowtls handshake port must be between 1 and 65535")
	}
	if s.FallbackServerName != "" && host != snellFallbackAddress {
		return fmt.Errorf("snell shadowtls website fallback must use %s", snellFallbackAddress)
	}
	return nil
}

func (s *SnellShadowTLS) HandshakePort() uint16 {
	if s.Handshake.ServerPort == 0 {
		return 443
	}
	return uint16(s.Handshake.ServerPort)
}

// ValidateListen prevents the public listener from dialing itself as its HTTPS origin.
func (s *SnellNode) ValidateListen(listenIP string, listenPort int) error {
	if err := s.validateWebsiteFallback(); err != nil {
		return err
	}
	var originPort uint16
	if s.WebsiteFallback != nil {
		originPort = s.WebsiteFallback.ServerPort
	} else if s.ShadowTLS != nil && s.ShadowTLS.Handshake.Server == snellFallbackAddress {
		originPort = s.ShadowTLS.HandshakePort()
	}
	if originPort == 0 || int(originPort) != listenPort {
		return nil
	}
	addr, err := netip.ParseAddr(listenIP)
	if err != nil {
		return fmt.Errorf("invalid Snell ListenIP %q: %w", listenIP, err)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.String() == snellFallbackAddress {
		return fmt.Errorf("Snell and the website fallback both use TCP %d on %s; use a separate HTTPS port or set ListenIP to the node's public interface address", listenPort, snellFallbackAddress)
	}
	return nil
}

type ArtXNode struct {
	CommonNode
	PublicHost      string       `json:"public_host"`
	PublicPort      int          `json:"public_port"`
	Underlay        string       `json:"underlay"`
	WireVersion     int          `json:"wire_version"`
	FlowControl     string       `json:"flow_control"`
	Profile         string       `json:"profile"`
	ProfileVersion  int          `json:"profile_version"`
	UDP             bool         `json:"udp"`
	UDPMode         string       `json:"udp_mode"`
	TlsSettings     TlsSettings  `json:"tls_settings"`
	TlsSettingsBack *TlsSettings `json:"tlsSettings"`
	PaddingScheme   []string     `json:"padding_scheme,omitempty"`
	Fallback        ArtXFallback `json:"fallback"`
	Behavior        ArtXBehavior `json:"behavior"`
}

const (
	ArtXFlowControlLegacy        = "legacy"
	ArtXFlowControlMediumLatency = "medium_latency"
	ArtXFlowControlHighLatency   = "high_latency"
	// ArtXFlowControlAuto lets the core size each connection's window from
	// the measured bandwidth-delay product. The scale below is an upper
	// bound rather than a fixed setting: the core clamps it further by the
	// client offer, the user's plan rate and the host pressure ceiling.
	ArtXFlowControlAuto          = "auto"
	ArtXMediumLatencyWindowScale = 3
	ArtXHighLatencyWindowScale   = 4
	ArtXAutoWindowScale          = 4
)

type ArtXFallback struct {
	Enabled bool   `json:"enabled"`
	Origin  string `json:"origin"`
}

type ArtXBehavior struct {
	Padding       string `json:"padding"`
	Keepalive     string `json:"keepalive"`
	ErrorResponse string `json:"error_response"`
}

// RealityParams returns the REALITY parameters the panel sent for this node,
// and whether this node type can carry them at all.
//
// REALITY is a property of the TCP stream rather than of the proxy protocol on
// top of it, so every stream protocol can serve it; only the struct the panel
// decoded the settings into differs per node type.
func (n *NodeInfo) RealityParams() (TlsSettings, RealityConfig, bool) {
	switch {
	case n.VAllss != nil:
		return n.VAllss.TlsSettings, n.VAllss.RealityConfig, true
	case n.Trojan != nil:
		return n.Trojan.TlsSettings, n.Trojan.RealityConfig, true
	case n.AnyTls != nil:
		return n.AnyTls.TlsSettings, n.AnyTls.RealityConfig, true
	default:
		return TlsSettings{}, RealityConfig{}, false
	}
}

type RawDNS struct {
	DNSMap  map[string]map[string]interface{}
	DNSJson []byte
}

type Rules struct {
	Regexp   []string
	Protocol []string
}

var xhttpObjectLikeKeys = map[string]struct{}{
	"downloadSettings":  {},
	"extra":             {},
	"headers":           {},
	"realitySettings":   {},
	"sockopt":           {},
	"splithttpSettings": {},
	"tlsSettings":       {},
	"xhttpSettings":     {},
	"xmux":              {},
}

// hysteriaVersion reads the protocol generation out of a node config payload.
// A missing or unparsable version yields 0 so the caller can fall back to the
// configured node type rather than guessing.
func hysteriaVersion(body []byte) int {
	var probe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return 0
	}
	if probe.Version < 0 {
		return 0
	}
	return probe.Version
}

func (c *Client) GetNodeInfo() (node *NodeInfo, err error) {
	return c.fetchNodeInfo(nil)
}

func (c *Client) fetchNodeInfo(save *PreparedNode) (node *NodeInfo, err error) {
	const path = "/api/v1/server/UniProxy/config"
	c.etagMu.Lock()
	currentEtag := c.nodeEtag
	currentHash := c.nodeConfigHash
	cacheVersion := c.nodeCacheVersion
	retryVersion := c.nodeRetryVersion
	c.etagMu.Unlock()

	r, err := c.client.
		R().
		SetHeader("If-None-Match", currentEtag).
		SetHeader("X-N2X-Reality-Host", "1").
		SetHeader("X-N2X-Domain-Usage", c.Domains.Header()).
		SetHeader("X-N2X-Domain-Day", "1").
		SetHeader("X-N2X-Domain-Active", "1").
		SetHeader("X-N2X-Domain-Live", "1").
		ForceContentType("application/json").
		Get(path)

	if err = c.checkResponse(r, path, err); err != nil {
		return nil, err
	}
	c.Domains.observe(r.Header().Get("X-N2X-Domain-Rate"))
	c.Domains.offer(r.Header().Get("X-N2X-Domain-Query"))
	if r.StatusCode() == 304 {
		return nil, nil
	}
	if r != nil {
		defer func() {
			if r.RawBody() != nil {
				r.RawBody().Close()
			}
		}()
	} else {
		return nil, fmt.Errorf("received nil response")
	}
	body := r.Body()
	etag := r.Header().Get("ETag")
	if save != nil {
		save.Config = body
		save.ConfigETag = etag
	}
	return c.decodeNodeInfo(body, etag, currentHash, cacheVersion, retryVersion)
}

func (c *Client) decodeNodeInfo(body []byte, etag, currentHash string, cacheVersion, retryVersion uint64) (node *NodeInfo, err error) {
	node = &NodeInfo{
		Id:   c.NodeId,
		Type: c.NodeType,
		RawDNS: RawDNS{
			DNSMap:  make(map[string]map[string]interface{}),
			DNSJson: []byte(""),
		},
	}
	// parse protocol params
	var cm *CommonNode
	switch c.NodeType {
	case "vmess", "vless":
		rsp := &VAllssNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode v2ray params error: %s", err)
		}
		if len(rsp.NetworkSettingsBack) > 0 {
			rsp.NetworkSettings = rsp.NetworkSettingsBack
			rsp.NetworkSettingsBack = nil
		}
		if rsp.TlsSettingsBack != nil {
			rsp.TlsSettings = mergeLegacyTLSSettings(rsp.TlsSettings, rsp.TlsSettingsBack)
			rsp.TlsSettingsBack = nil
		}
		rsp.NetworkSettings, err = normalizeLegacyXHTTPSettings(rsp.Network, rsp.NetworkSettings)
		if err != nil {
			return nil, fmt.Errorf("normalize xhttp settings error: %s", err)
		}
		cm = &rsp.CommonNode
		node.VAllss = rsp
		node.Security = node.VAllss.Tls
	case "shadowsocks":
		rsp := &ShadowsocksNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode shadowsocks params error: %s", err)
		}
		cm = &rsp.CommonNode
		node.Shadowsocks = rsp
		node.Security = None
	case "trojan":
		rsp := &TrojanNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode trojan params error: %s", err)
		}
		if rsp.TlsSettingsBack != nil {
			rsp.TlsSettings = mergeLegacyTLSSettings(rsp.TlsSettings, rsp.TlsSettingsBack)
			rsp.TlsSettingsBack = nil
		}
		cm = &rsp.CommonNode
		node.Trojan = rsp
		node.Security = securityFromTLS(rsp.Tls)
	case "anytls":
		rsp := &AnyTlsNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode anytls params error: %s", err)
		}
		if rsp.TlsSettingsBack != nil {
			rsp.TlsSettings = mergeLegacyTLSSettings(rsp.TlsSettings, rsp.TlsSettingsBack)
			rsp.TlsSettingsBack = nil
		}
		cm = &rsp.CommonNode
		node.AnyTls = rsp
		node.Security = securityFromTLS(rsp.Tls)
	case "artx":
		rsp := &ArtXNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode artx params error: %s", err)
		}
		normalizeArtXNode(rsp)
		cm = &rsp.CommonNode
		node.ArtX = rsp
		node.Security = Tls
	case "tuic":
		rsp := &TuicNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode tuic params error: %s", err)
		}
		if rsp.TlsSettingsBack != nil {
			rsp.TlsSettings = mergeLegacyTLSSettings(rsp.TlsSettings, rsp.TlsSettingsBack)
			rsp.TlsSettingsBack = nil
		}
		// sing-box implements TUIC v5 only. Serving v5 to a node the panel
		// pinned to an older generation would fail every client handshake
		// with nothing in the log explaining why.
		if rsp.Version != 0 && rsp.Version < 5 {
			return nil, fmt.Errorf("tuic v%d is not supported, only v5", rsp.Version)
		}
		cm = &rsp.CommonNode
		node.Tuic = rsp
		node.Security = Tls
	case "hysteria", "hysteria2":
		// Panels model Hysteria as one node type carrying a version field
		// rather than as two types: 1 is Hysteria, 2 is Hysteria2. They are
		// different wire protocols served by different inbounds, so the
		// version decides which one to build and node.Type is rewritten to
		// match — the core selector reads it to route the node.
		version := hysteriaVersion(body)
		if version == 0 {
			// A panel that models the generation as its own node type sends
			// no version; fall back to what the operator configured.
			version = 1
			if c.NodeType == "hysteria2" {
				version = 2
			}
		}
		if version >= 2 {
			rsp := &Hysteria2Node{}
			err = json.Unmarshal(body, rsp)
			if err != nil {
				return nil, fmt.Errorf("decode hysteria2 params error: %s", err)
			}
			if rsp.TlsSettingsBack != nil {
				rsp.TlsSettings = mergeLegacyTLSSettings(rsp.TlsSettings, rsp.TlsSettingsBack)
				rsp.TlsSettingsBack = nil
			}
			cm = &rsp.CommonNode
			node.Hysteria2 = rsp
			node.Type = "hysteria2"
		} else {
			rsp := &HysteriaNode{}
			err = json.Unmarshal(body, rsp)
			if err != nil {
				return nil, fmt.Errorf("decode hysteria params error: %s", err)
			}
			if rsp.TlsSettingsBack != nil {
				rsp.TlsSettings = mergeLegacyTLSSettings(rsp.TlsSettings, rsp.TlsSettingsBack)
				rsp.TlsSettingsBack = nil
			}
			cm = &rsp.CommonNode
			node.Hysteria = rsp
			node.Type = "hysteria"
		}
		node.Security = Tls
	case "shadowtls":
		rsp := &ShadowTLSNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode shadowtls params error: %s", err)
		}
		normalizeShadowTLSNode(rsp)
		cm = &rsp.CommonNode
		node.ShadowTLS = rsp
		// ShadowTLS terminates the camouflage handshake itself and the inner
		// Shadowsocks layer needs no certificate of its own.
		node.Security = None
	case "naive":
		rsp := &NaiveNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode naive params error: %s", err)
		}
		if rsp.TlsSettingsBack != nil {
			rsp.TlsSettings = mergeLegacyTLSSettings(rsp.TlsSettings, rsp.TlsSettingsBack)
			rsp.TlsSettingsBack = nil
		}
		cm = &rsp.CommonNode
		node.Naive = rsp
		node.Security = Tls
	case "snell":
		rsp := &SnellNode{}
		if err = json.Unmarshal(body, rsp); err != nil {
			return nil, fmt.Errorf("decode snell params error: %w", err)
		}
		if rsp.Version != SnellVersion {
			return nil, fmt.Errorf("unsupported panel Snell version: %d (use %d)", rsp.Version, SnellVersion)
		}
		if len(rsp.PSK) < 12 || len(rsp.PSK) > 255 {
			return nil, fmt.Errorf("snell: psk length must be between 12 and 255 bytes")
		}
		switch rsp.Mode {
		case "", SnellModeDefault:
			rsp.Mode = SnellModeDefault
		case SnellModeUnshaped:
		default:
			return nil, fmt.Errorf("unsupported panel Snell mode: %q", rsp.Mode)
		}
		if rsp.ShadowTLS != nil {
			if err := rsp.ShadowTLS.Validate(); err != nil {
				return nil, err
			}
		}
		if err := rsp.validateWebsiteFallback(); err != nil {
			return nil, err
		}
		cm = &rsp.CommonNode
		node.Snell = rsp
	default:
		return nil, fmt.Errorf("unsupported node type: %s", c.NodeType)
	}

	// parse rules and dns
	for i, route := range cm.Routes {
		if route.Action != "block" && route.Action != "dns" {
			continue
		}
		matches, err := route.matchValues()
		if err != nil {
			return nil, fmt.Errorf("route %d: %w", i, err)
		}
		switch route.Action {
		case "block":
			for j, v := range matches {
				if strings.HasPrefix(v, "protocol:") {
					node.Rules.Protocol = append(node.Rules.Protocol, strings.TrimPrefix(v, "protocol:"))
				} else {
					pattern := strings.TrimPrefix(v, "regexp:")
					if _, err := regexp.Compile(pattern); err != nil {
						return nil, fmt.Errorf("route %d: match[%d] is not a valid regular expression", i, j)
					}
					node.Rules.Regexp = append(node.Rules.Regexp, pattern)
				}
			}
		case "dns":
			if len(matches) == 0 {
				return nil, fmt.Errorf("route %d: DNS match must not be empty", i)
			}
			if matches[0] != "main" {
				address := route.ActionValue
				if strings.Contains(address, ":") && !strings.Contains(address, "/") {
					if _, _, err := net.SplitHostPort(address); err != nil {
						return nil, fmt.Errorf("route %d: invalid DNS host and port", i)
					}
				}
				node.RawDNS.DNSMap[strconv.Itoa(i)] = map[string]interface{}{
					"address": address,
					"domains": matches,
				}
			} else {
				dns := []byte(strings.Join(matches[1:], ""))
				if len(dns) > 0 && !json.Valid(dns) {
					return nil, fmt.Errorf("route %d: invalid inline DNS JSON", i)
				}
				node.RawDNS.DNSJson = dns
			}
		}
	}

	// set interval
	//
	// base_config is optional: a panel that omits it used to crash the agent
	// here on a nil dereference. Fall back to the 60s that both X-Board and
	// V2board default to. A present-but-zero value is left alone, since
	// node/task.go already treats zero as "keep the current interval".
	const defaultInterval = 60 * time.Second
	node.PushInterval = defaultInterval
	node.PullInterval = defaultInterval
	node.DeviceLimitTolerance = 1
	if cm.BaseConfig != nil {
		node.PushInterval = intervalToTime(cm.BaseConfig.PushInterval)
		node.PullInterval = intervalToTime(cm.BaseConfig.PullInterval)
		node.DeviceLimitTolerance = toleranceToInt(cm.BaseConfig.DeviceLimitTolerance, 1)
		node.DeviceLimitIgnoredIPs = ignoredIPsToList(cm.BaseConfig.DeviceLimitIgnoredIPs)
		node.DeviceLimitCDNDisabled = ignoredIPsToList(cm.BaseConfig.DeviceLimitCDNDisabled)
	}
	node.CertConfig = cm.CertConfig
	node.DynamicSpeedLimit = cm.DynamicSpeedLimit
	node.DynamicSpeedCommands = cm.DynamicSpeedCommands
	if err := node.DynamicSpeedLimit.Validate(); err != nil {
		return nil, fmt.Errorf("invalid panel dynamic speed policy: %w", err)
	}

	node.Common = cm
	// clear
	cm.Routes = nil
	cm.BaseConfig = nil
	cm.CertConfig = nil
	cm.DynamicSpeedLimit = nil
	cm.DynamicSpeedCommands = nil

	// Compare the decoded, normalized settings, not the panel's JSON bytes.
	// Formatting, ignored metadata and equivalent legacy aliases do not
	// change the running inbound and must not force a listener rebuild.
	raw, err := json.Marshal(node)
	if err != nil {
		return nil, fmt.Errorf("encode normalized node config: %w", err)
	}
	canonical, err := jsonutil.Canonical(raw)
	if err != nil {
		return nil, fmt.Errorf("normalize node config: %w", err)
	}
	hash := sha256.Sum256(canonical)
	newConfigHash := hex.EncodeToString(hash[:])
	if currentHash == newConfigHash {
		c.etagMu.Lock()
		if c.nodeCacheVersion == cacheVersion {
			c.nodeEtag = etag
		}
		c.etagMu.Unlock()
		return nil, nil
	}

	// Only cache a successfully decoded config. An invalid response must be
	// retried, and a push/retry arriving in flight must keep its invalidation.
	c.etagMu.Lock()
	// A push requires another HTTP fetch, but this successfully decoded
	// change is still being handed to the controller. Remember its content
	// unless a failed rebuild explicitly requested another attempt.
	if c.nodeRetryVersion == retryVersion {
		c.nodeConfigHash = newConfigHash
	}
	if c.nodeCacheVersion == cacheVersion {
		c.nodeEtag = etag
	}
	c.etagMu.Unlock()

	return node, nil
}

func normalizeArtXNode(node *ArtXNode) {
	if node.TlsSettingsBack != nil {
		node.TlsSettings = mergeLegacyTLSSettings(node.TlsSettings, node.TlsSettingsBack)
		node.TlsSettingsBack = nil
	}
	if strings.TrimSpace(node.Underlay) == "" {
		node.Underlay = "anytls"
	}
	node.FlowControl = strings.TrimSpace(node.FlowControl)
	if node.FlowControl == "" || node.Underlay != "artx-wire" {
		node.FlowControl = ArtXFlowControlLegacy
	}
	if strings.TrimSpace(node.Profile) == "" {
		node.Profile = "balanced"
	}
	if node.ProfileVersion < 1 {
		node.ProfileVersion = 1
	}
	if strings.TrimSpace(node.UDPMode) == "" || !node.UDP || node.Underlay != "artx-wire" {
		node.UDPMode = "compat"
	}
}

// normalizeShadowTLSNode fills in the defaults for the fields a panel is not
// guaranteed to send. ShadowTLS is not part of the stock X-Board node schema,
// so a partially populated payload is the common case rather than an error.
func normalizeShadowTLSNode(node *ShadowTLSNode) {
	// v3 is the only version that resists the active probing attacks v1 and
	// v2 are known to be vulnerable to, so it is the default.
	if node.Version < 1 || node.Version > 3 {
		node.Version = 3
	}
	if strings.TrimSpace(node.Cipher) == "" {
		node.Cipher = "2022-blake3-aes-128-gcm"
	}
	if strings.TrimSpace(node.Handshake.Server) == "" {
		// Fall back to the node's own advertised name so the camouflage
		// target at least resolves rather than failing every handshake.
		if strings.TrimSpace(node.ServerName) != "" {
			node.Handshake.Server = node.ServerName
		} else {
			node.Handshake.Server = node.Host
		}
	}
	if node.Handshake.ServerPort == 0 {
		node.Handshake.ServerPort = 443
	}
	switch strings.ToLower(strings.TrimSpace(node.WildcardSNI)) {
	case "authed", "all":
		node.WildcardSNI = strings.ToLower(strings.TrimSpace(node.WildcardSNI))
	default:
		node.WildcardSNI = "off"
	}
}

func mergeLegacyTLSSettings(current TlsSettings, legacy *TlsSettings) TlsSettings {
	if legacy == nil {
		return current
	}
	return *legacy
}

func normalizeLegacyXHTTPSettings(network string, raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || (network != "xhttp" && network != "splithttp") {
		return raw, nil
	}

	var payload any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}

	normalized, changed := normalizeLegacyXHTTPValue(payload)
	if !changed {
		return raw, nil
	}

	encoded, err := json.Marshal(normalized)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func normalizeLegacyXHTTPValue(value any) (any, bool) {
	switch typed := value.(type) {
	case map[string]any:
		changed := false
		for key, child := range typed {
			if shouldNormalizeObjectLikeArray(key, child) {
				typed[key] = map[string]any{}
				changed = true
				child = typed[key]
			}
			normalized, childChanged := normalizeLegacyXHTTPValue(child)
			if childChanged {
				typed[key] = normalized
				changed = true
			}
		}
		return typed, changed
	case []any:
		changed := false
		for index, child := range typed {
			normalized, childChanged := normalizeLegacyXHTTPValue(child)
			if childChanged {
				typed[index] = normalized
				changed = true
			}
		}
		return typed, changed
	default:
		return value, false
	}
}

func shouldNormalizeObjectLikeArray(key string, value any) bool {
	if _, ok := xhttpObjectLikeKeys[key]; !ok {
		return false
	}
	items, ok := value.([]any)
	return ok && len(items) == 0
}

// ignoredIPsToList decodes device_limit_ignored_ips (and the sibling
// device_limit_cdn_disabled list) leniently: a JSON
// array of strings, or a single comma/whitespace-separated string. Entries
// are trimmed; validation happens in the limiter so one malformed entry
// cannot discard the rest.
func ignoredIPsToList(i interface{}) []string {
	var raw []string
	switch v := i.(type) {
	case []interface{}:
		for _, item := range v {
			if str, ok := item.(string); ok {
				raw = append(raw, str)
			}
		}
	case []string:
		raw = v
	case string:
		raw = strings.FieldsFunc(v, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
		})
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// toleranceToInt mirrors intervalToTime's lenient decoding for the
// device_limit_tolerance field; def is returned when the field is absent or
// malformed. Negative values are clamped to zero.
func toleranceToInt(i interface{}, def int) int {
	result := def
	switch v := i.(type) {
	case nil:
	case float64:
		result = int(v)
	case int:
		result = v
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			result = n
		}
	}
	if result < 0 {
		result = 0
	}
	return result
}

func intervalToTime(i interface{}) time.Duration {
	// reflect.TypeOf(nil) is nil, so Kind() below would panic on a JSON null
	// or an absent field.
	if i == nil {
		return 0
	}
	switch reflect.TypeOf(i).Kind() {
	case reflect.Int:
		return time.Duration(i.(int)) * time.Second
	case reflect.String:
		i, _ := strconv.Atoi(i.(string))
		return time.Duration(i) * time.Second
	case reflect.Float64:
		return time.Duration(i.(float64)) * time.Second
	default:
		return time.Duration(reflect.ValueOf(i).Int()) * time.Second
	}
}
