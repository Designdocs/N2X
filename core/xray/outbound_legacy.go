package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// legacyOutboundServers names the list that held the one remote server of an
// outbound before Xray v26.12.31 accepted only the flat form.
var legacyOutboundServers = map[string]string{
	"vless":       "vnext",
	"vmess":       "vnext",
	"trojan":      "servers",
	"shadowsocks": "servers",
	"socks":       "servers",
	"http":        "servers",
}

type jsonObject map[string]json.RawMessage

// take removes name and returns its value. Xray matches keys without case.
func (o jsonObject) take(name string) json.RawMessage {
	value := o[name]
	for key := range o {
		if strings.EqualFold(key, name) {
			if value == nil {
				value = o[key]
			}
			delete(o, key)
		}
	}
	if string(value) == "null" {
		return nil
	}
	return value
}

func (o jsonObject) has(name string) bool {
	for key, value := range o {
		if strings.EqualFold(key, name) && string(value) != "null" {
			return true
		}
	}
	return false
}

// upgradeOutbound rewrites the outbound formats that Xray v26.12.31 removed,
// so that files written by earlier N2X releases and install scripts keep
// working. Entries that already use the current format are returned unchanged.
func upgradeOutbound(entry []byte) ([]byte, error) {
	var outbound jsonObject
	if err := json.Unmarshal(entry, &outbound); err != nil {
		return nil, err
	}
	var protocol string
	for key, value := range outbound {
		if strings.EqualFold(key, "protocol") {
			if err := json.Unmarshal(value, &protocol); err != nil {
				return nil, fmt.Errorf("protocol: %w", err)
			}
		}
	}
	protocol = strings.ToLower(protocol)
	list, ok := legacyOutboundServers[protocol]
	if !ok {
		return entry, nil
	}
	settings := jsonObject{}
	if raw := outbound.take("settings"); raw != nil {
		if err := json.Unmarshal(raw, &settings); err != nil {
			return nil, fmt.Errorf("%s settings: %w", protocol, err)
		}
	}
	if servers := settings.take(list); servers != nil && !settings.has("address") {
		if err := settings.flatten(protocol, list, servers); err != nil {
			return nil, err
		}
	}
	// The core reads a missing address as 0.0.0.0. SOCKS and HTTP have always
	// left this to the connection, or to the check of a live reload.
	if !settings.has("address") && protocol != "socks" && protocol != "http" {
		return nil, fmt.Errorf(`%s settings: "address" is not set`, protocol)
	}
	if protocol == "vless" || protocol == "vmess" {
		if mux := outbound.take("mux"); mux != nil && !settings.has("multiplex") {
			multiplex, err := upgradeMux(mux)
			if err != nil {
				return nil, err
			}
			if multiplex != nil {
				settings["multiplex"] = multiplex
			}
		}
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	outbound["settings"] = raw
	return json.Marshal(outbound)
}

// flatten moves the only server and its only user up into the settings.
func (o jsonObject) flatten(protocol, list string, raw json.RawMessage) error {
	var servers []jsonObject
	if err := json.Unmarshal(raw, &servers); err != nil {
		return fmt.Errorf("%s %s: %w", protocol, list, err)
	}
	if len(servers) != 1 {
		return fmt.Errorf("%s settings: %q needs exactly one member; use one outbound per server", protocol, list)
	}
	server := servers[0]
	users := server.take("users")
	for key, value := range server {
		o.take(key)
		o[key] = value
	}
	var members []jsonObject
	if users != nil {
		if err := json.Unmarshal(users, &members); err != nil {
			return fmt.Errorf("%s users: %w", protocol, err)
		}
	}
	switch {
	case len(members) > 1:
		return fmt.Errorf(`%s settings: "users" needs at most one member; use one outbound per user`, protocol)
	case len(members) == 0 && list == "vnext":
		return fmt.Errorf(`%s settings: "users" needs exactly one member`, protocol)
	case len(members) == 1:
		if members[0].has("reverse") {
			return errors.New(`vless settings: "reverse" needs the flat settings format`)
		}
		for key, value := range members[0] {
			o.take(key)
			o[key] = value
		}
	}
	return nil
}

// upgradeMux translates the outbound "mux" object into "settings.multiplex".
func upgradeMux(raw json.RawMessage) (json.RawMessage, error) {
	var mux struct {
		Enabled         bool   `json:"enabled"`
		Concurrency     int16  `json:"concurrency"`
		XudpConcurrency int16  `json:"xudpConcurrency"`
		XudpProxyUDP443 string `json:"xudpProxyUDP443"`
	}
	if err := json.Unmarshal(raw, &mux); err != nil {
		return nil, fmt.Errorf("mux: %w", err)
	}
	if !mux.Enabled {
		return nil, nil
	}
	// The former core raised every limit from 0 to 128 to 128, and a negative
	// one turned that pool off.
	connections := mux.Concurrency
	if connections >= 0 {
		connections = max(connections, 128)
	}
	return json.Marshal(map[string]any{
		"maxInnerConns":     max(connections, 0),
		"xudpMaxInnerConns": max(mux.XudpConcurrency, 0),
		"xudpProxyUDP443":   mux.XudpProxyUDP443,
	})
}
