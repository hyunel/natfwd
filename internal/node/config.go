package node

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/hyunel/natfwd/internal/hub"
	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

const (
	DefaultBind         = "[::]:0"
	DefaultBatch        = transport.DefaultBatch
	DefaultReaders      = 0
	DefaultRcvBuf       = 4 << 20
	DefaultSndBuf       = 4 << 20
	DefaultKeepalive    = 15 * time.Second
	DefaultPunchTimeout = 3 * time.Second
	maxBatch            = 1024
	maxReaders          = 64
	maxUint8            = 255
)

type ForwardConfig struct {
	Name   string
	Proto  wire.Transport // TransportUDP (default if 0) or TransportTCP
	Listen netip.AddrPort
	Target netip.AddrPort
}

func (f ForwardConfig) EffectiveProto() wire.Transport {
	if f.Proto == wire.TransportTCP {
		return wire.TransportTCP
	}
	return wire.TransportUDP
}

type PathConfig struct {
	Transport wire.Transport
	Bind      transport.BindSpec
	Obfs      wire.ObfsConfig
	Relay     wire.RelayChain
	Wildcard  bool // true when via = ["*"]
	Priority  uint8
	Weight    uint8

	rawVia []string
}

type PeerConfig struct {
	Name           string
	PubKey         wire.PublicKey
	Endpoints      []netip.AddrPort
	Multipath      wire.ScheduleMode
	RedundantPaths int
	Paths          []PathConfig
	DefaultPaths   bool
	Forwards       []ForwardConfig
	Allow          tunnel.ACL
	AllowAllPeers  bool
	AllowPeers     []wire.KeyID
}

func (p *PeerConfig) AllowsRelayTo(peerID wire.KeyID) bool {
	return p.AllowAllPeers || slices.Contains(p.AllowPeers, peerID)
}

func (p *PeerConfig) Path(tr wire.Transport) (PathConfig, bool) {
	for _, path := range p.Paths {
		if path.Transport == tr {
			return path, true
		}
	}
	return PathConfig{}, false
}

type Tuning struct {
	Batch        int
	Readers      int
	RcvBuf       int
	SndBuf       int
	Keepalive    time.Duration
	PunchTimeout time.Duration
}

func (t Tuning) tunnelTuning() tunnel.Tuning {
	return tunnel.Tuning{RcvBuf: t.RcvBuf, SndBuf: t.SndBuf, Batch: t.Batch}
}

type Config struct {
	Name       string
	PrivateKey *wire.PrivateKey
	Hubs       []hub.Target
	WANBinds   []transport.BindSpec
	Peers      []PeerConfig
	Tuning     Tuning
}

type Overrides struct {
	Name    string
	Key     string
	KeyFile string
	Bind    string
	HubAddr string
}

type rawNodeFile struct {
	Node struct {
		Name    string `toml:"name"`
		KeyFile string `toml:"key_file"`
		Key     string `toml:"key"`
		Bind    string `toml:"bind"`
	} `toml:"node"`
	Hub []struct {
		Addrs  []string `toml:"addrs"`
		PubKey string   `toml:"pubkey"`
	} `toml:"hub"`
	Peer   []rawPeer `toml:"peer"`
	Tuning rawTuning `toml:"tuning"`
}

type rawPeer struct {
	Name           string    `toml:"name"`
	PubKey         string    `toml:"pubkey"`
	Endpoints      []string  `toml:"endpoints"`
	Allow          []string  `toml:"allow"`
	Multipath      string    `toml:"multipath"`
	RedundantPaths int       `toml:"redundant_paths"`
	Paths          []rawPath `toml:"paths"`
	Forward        []struct {
		Name   string `toml:"name"`
		Proto  string `toml:"proto"`
		Listen string `toml:"listen"`
		Target string `toml:"target"`
	} `toml:"forward"`
}

type rawPath struct {
	Transport string   `toml:"transport"`
	Bind      string   `toml:"bind"`
	Via       []string `toml:"via"`
	Obfuscate string   `toml:"obfuscate"`
	Host      string   `toml:"host"`
	Priority  int      `toml:"priority"`
	Weight    int      `toml:"weight"`
}

type rawTuning struct {
	Batch        int    `toml:"batch"`
	Readers      int    `toml:"readers"`
	RcvBuf       string `toml:"rcvbuf"`
	SndBuf       string `toml:"sndbuf"`
	Keepalive    string `toml:"keepalive"`
	PunchTimeout string `toml:"punch_timeout"`
}

func LoadConfig(path string, ov Overrides) (*Config, error) {
	var raw rawNodeFile
	if path != "" {
		md, err := toml.DecodeFile(path, &raw)
		if err != nil {
			return nil, fmt.Errorf("node config: %s: %w", path, err)
		}
		if unknown := md.Undecoded(); len(unknown) > 0 {
			names := make([]string, len(unknown))
			for i, k := range unknown {
				names[i] = k.String()
			}
			return nil, fmt.Errorf("node config: %s: unknown field(s): %s", path, strings.Join(names, ", "))
		}
	}
	if ov.Name != "" {
		raw.Node.Name = ov.Name
	}
	if ov.Key != "" {
		raw.Node.Key, raw.Node.KeyFile = ov.Key, ""
	} else if ov.KeyFile != "" {
		raw.Node.Key, raw.Node.KeyFile = "", ov.KeyFile
	}
	if ov.Bind != "" {
		raw.Node.Bind = ov.Bind
	}
	if ov.HubAddr != "" {
		if len(raw.Hub) == 0 {
			raw.Hub = make([]struct {
				Addrs  []string `toml:"addrs"`
				PubKey string   `toml:"pubkey"`
			}, 1)
		}
		raw.Hub = raw.Hub[:1]
		raw.Hub[0].Addrs = transport.SplitList(ov.HubAddr)
	}
	return resolveNode(&raw)
}

func resolveNode(raw *rawNodeFile) (*Config, error) {
	n := &Config{Name: raw.Node.Name}

	key, err := wire.LoadPrivateKey(raw.Node.Key, raw.Node.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("node config: %w", err)
	}
	n.PrivateKey = key
	selfPub := key.Public()
	selfID := selfPub.ID()
	if n.Name == "" {
		n.Name = selfPub.Short()
	}

	var defaultBind transport.BindSpec
	explicitDefault := raw.Node.Bind != ""
	if explicitDefault {
		defaultBind, err = transport.ResolveBind(raw.Node.Bind)
		if err != nil {
			return nil, fmt.Errorf("node config: node.bind: %w", err)
		}
	}

	seenHub := map[wire.PublicKey]bool{}
	seenHubAddr := map[netip.AddrPort]bool{}
	for i, h := range raw.Hub {
		if len(h.Addrs) == 0 {
			return nil, fmt.Errorf("node config: hub[%d]: addrs is required", i)
		}
		pub, err := wire.ParsePublicKey(h.PubKey)
		if err != nil {
			return nil, fmt.Errorf("node config: hub[%d].pubkey: %w", i, err)
		}
		if seenHub[pub] {
			return nil, fmt.Errorf("node config: hub[%d]: duplicate hub public key", i)
		}
		seenHub[pub] = true

		target := hub.Target{PubKey: pub}
		for _, a := range h.Addrs {
			ap, err := transport.ResolveAddrPort(a)
			if err != nil {
				return nil, fmt.Errorf("node config: hub[%d].addrs: %w", i, err)
			}
			if ap.Port() == 0 {
				return nil, fmt.Errorf("node config: hub[%d].addrs: port must not be zero", i)
			}
			if seenHubAddr[ap] {
				return nil, fmt.Errorf("node config: hub[%d].addrs: duplicate address %s", i, ap)
			}
			seenHubAddr[ap] = true
			target.Addrs = append(target.Addrs, ap)
		}
		n.Hubs = append(n.Hubs, target)
	}

	seenPeer := map[wire.PublicKey]bool{}
	seenPeerName := map[string]wire.KeyID{}
	seenListen := map[listenSlot]bool{}
	peerByID := map[wire.KeyID]bool{}
	for i, p := range raw.Peer {
		peer, err := resolvePeer(i, p, seenListen)
		if err != nil {
			return nil, err
		}
		if peer.PubKey == selfPub {
			return nil, fmt.Errorf("node config: peer[%d]: peer key equals this node's own key", i)
		}
		if seenPeer[peer.PubKey] {
			return nil, fmt.Errorf("node config: peer[%d]: duplicate peer public key", i)
		}
		if _, dupName := seenPeerName[peer.Name]; dupName {
			return nil, fmt.Errorf("node config: peer[%d]: duplicate peer name %q", i, peer.Name)
		}
		seenPeer[peer.PubKey] = true
		id := peer.PubKey.ID()
		seenPeerName[peer.Name] = id
		peerByID[id] = true
		n.Peers = append(n.Peers, *peer)
	}

	// Resolve [[peer]].allow (covering both local IP/CIDR/port ACLs and peer relay targets) and explicit via chains.
	for pi := range n.Peers {
		peer := &n.Peers[pi]
		peerID := peer.PubKey.ID()
		acl, allowAllPeers, allowPeers, err := resolvePeerAllow(raw.Peer[pi].Allow, peerID, seenPeerName, peerByID)
		if err != nil {
			return nil, fmt.Errorf("node config: peer[%d].allow: %w", pi, err)
		}
		peer.Allow = acl
		peer.AllowAllPeers = allowAllPeers
		peer.AllowPeers = allowPeers

		seenChain := make(map[wire.RelayChain]bool)
		seenWildcard := false
		for j := range peer.Paths {
			pc := &peer.Paths[j]
			if pc.Transport != wire.TransportRelay {
				continue
			}
			if pc.Wildcard {
				if seenWildcard {
					return nil, fmt.Errorf("node config: peer[%d].paths[%d].via: duplicate wildcard \"*\"", pi, j)
				}
				seenWildcard = true
				continue
			}
			hops := make([]wire.KeyID, 0, len(pc.rawVia))
			for hi, token := range pc.rawVia {
				id, err := resolvePeerRef(token, seenPeerName)
				if err != nil {
					return nil, fmt.Errorf("node config: peer[%d].paths[%d].via[%d]: %w", pi, j, hi, err)
				}
				if id == selfID {
					return nil, fmt.Errorf("node config: peer[%d].paths[%d].via[%d]: hop cannot be this node itself", pi, j, hi)
				}
				if id == peerID {
					return nil, fmt.Errorf("node config: peer[%d].paths[%d].via[%d]: hop cannot be target peer %q", pi, j, hi, peer.Name)
				}
				if hi == 0 && !peerByID[id] {
					return nil, fmt.Errorf("node config: peer[%d].paths[%d].via[0]: first hop %q must be a configured [[peer]]", pi, j, token)
				}
				hops = append(hops, id)
			}
			chain, ok := wire.NewRelayChain(hops...)
			if !ok {
				return nil, fmt.Errorf("node config: peer[%d].paths[%d].via: invalid or cyclic relay chain", pi, j)
			}
			if seenChain[chain] {
				return nil, fmt.Errorf("node config: peer[%d].paths[%d].via: duplicate relay chain", pi, j)
			}
			seenChain[chain] = true
			pc.Relay = chain
			pc.rawVia = nil
		}
	}

	n.WANBinds, err = deriveWANBinds(defaultBind, explicitDefault, n.Peers)
	if err != nil {
		return nil, err
	}

	n.Tuning, err = resolveTuning(raw.Tuning)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func resolvePeerAllow(entries []string, selfPeerID wire.KeyID, byName map[string]wire.KeyID, configured map[wire.KeyID]bool) (tunnel.ACL, bool, []wire.KeyID, error) {
	if len(entries) == 0 {
		return tunnel.AllowAny(), true, nil, nil
	}
	if len(entries) == 1 && strings.EqualFold(strings.TrimSpace(entries[0]), "none") {
		return tunnel.DenyAll(), false, nil, nil
	}

	var ipEntries []string
	var allowPeers []wire.KeyID
	seenPeers := make(map[wire.KeyID]bool)
	allowAllPeers := false

	addPeer := func(id wire.KeyID) error {
		if id == selfPeerID {
			return errors.New("cannot allow relay to the same peer itself")
		}
		if !configured[id] {
			return errors.New("relay target is not a configured [[peer]]")
		}
		if !seenPeers[id] {
			seenPeers[id] = true
			allowPeers = append(allowPeers, id)
		}
		return nil
	}

	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, false, nil, errors.New("empty")
		}
		if strings.EqualFold(s, "none") {
			return nil, false, nil, errors.New(`"none" cannot be combined with other allow entries`)
		}
		if s == "*" {
			ipEntries = append(ipEntries, "*")
			allowAllPeers = true
			continue
		}
		if strings.EqualFold(s, "peer:*") {
			allowAllPeers = true
			continue
		}
		if after, ok := strings.CutPrefix(s, "peer:"); ok {
			id, err := resolvePeerRef(after, byName)
			if err != nil {
				return nil, false, nil, err
			}
			if err := addPeer(id); err != nil {
				return nil, false, nil, err
			}
			continue
		}
		if id, ok := byName[s]; ok {
			if err := addPeer(id); err != nil {
				return nil, false, nil, err
			}
			continue
		}
		if pub, err := wire.ParsePublicKey(s); err == nil {
			if err := addPeer(pub.ID()); err != nil {
				return nil, false, nil, err
			}
			continue
		}
		ipEntries = append(ipEntries, s)
	}

	acl := tunnel.DenyAll()
	if len(ipEntries) > 0 {
		var err error
		acl, err = tunnel.ParseACL(ipEntries)
		if err != nil {
			return nil, false, nil, err
		}
	}
	if allowAllPeers {
		allowPeers = nil
	}
	return acl, allowAllPeers, allowPeers, nil
}

func resolvePeerRef(token string, byName map[string]wire.KeyID) (wire.KeyID, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return wire.KeyID{}, errors.New("empty peer reference")
	}
	if id, ok := byName[token]; ok {
		return id, nil
	}
	pub, err := wire.ParsePublicKey(token)
	if err != nil {
		return wire.KeyID{}, fmt.Errorf("unknown peer name or invalid pubkey %q", token)
	}
	return pub.ID(), nil
}

func resolveEndpoints(raw []string) ([]netip.AddrPort, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.AddrPort, 0, len(raw))
	seen := make(map[netip.AddrPort]bool, len(raw))
	for i, s := range raw {
		ap, err := transport.ResolveAddrPort(s)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		if ap.Port() == 0 {
			return nil, fmt.Errorf("[%d]: port must not be zero", i)
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if !seen[ap] {
			seen[ap] = true
			out = append(out, ap)
		}
	}
	return out, nil
}

type listenSlot struct {
	proto wire.Transport
	addr  netip.AddrPort
}

func resolvePeer(i int, p rawPeer, seenListen map[listenSlot]bool) (*PeerConfig, error) {
	pub, err := wire.ParsePublicKey(p.PubKey)
	if err != nil {
		return nil, fmt.Errorf("node config: peer[%d].pubkey: %w", i, err)
	}
	mode, ok := wire.ParseScheduleMode(strings.ToLower(strings.TrimSpace(p.Multipath)))
	if !ok {
		return nil, fmt.Errorf("node config: peer[%d].multipath: unknown mode %q", i, p.Multipath)
	}
	redPaths := p.RedundantPaths
	if redPaths == 0 {
		redPaths = p2p.DefaultRedundantPaths
	} else if redPaths < p2p.DefaultRedundantPaths || redPaths > maxUint8 {
		return nil, fmt.Errorf("node config: peer[%d].redundant_paths: must be between %d and %d", i, p2p.DefaultRedundantPaths, maxUint8)
	}

	eps, err := resolveEndpoints(p.Endpoints)
	if err != nil {
		return nil, fmt.Errorf("node config: peer[%d].endpoints: %w", i, err)
	}

	peer := &PeerConfig{
		Name:           strings.TrimSpace(p.Name),
		PubKey:         pub,
		Endpoints:      eps,
		Multipath:      mode,
		RedundantPaths: redPaths,
		DefaultPaths:   len(p.Paths) == 0,
	}
	if peer.Name == "" {
		peer.Name = pub.Short()
	}
	peer.Paths, err = resolvePaths(p.Paths)
	if err != nil {
		return nil, fmt.Errorf("node config: peer[%d].paths: %w", i, err)
	}
	if len(p.Forward) > wire.MaxForwardChannels {
		return nil, fmt.Errorf("node config: peer[%d]: at most %d forwards allowed", i, wire.MaxForwardChannels)
	}
	hasTCPPath := slices.ContainsFunc(peer.Paths, func(pc PathConfig) bool {
		return pc.Transport == wire.TransportTCP
	})
	seenName := map[string]bool{}
	for j, f := range p.Forward {
		proto := wire.TransportUDP
		switch strings.ToLower(strings.TrimSpace(f.Proto)) {
		case "", "udp":
			proto = wire.TransportUDP
		case "tcp":
			proto = wire.TransportTCP
		default:
			return nil, fmt.Errorf("node config: peer[%d].forward[%d].proto: %q is not udp or tcp", i, j, f.Proto)
		}
		fwd := ForwardConfig{Name: f.Name, Proto: proto}
		if f.Listen == "" || f.Target == "" {
			return nil, fmt.Errorf("node config: peer[%d].forward[%d]: both listen and target are required", i, j)
		}
		if fwd.Listen, err = transport.ResolveAddrPort(f.Listen); err != nil {
			return nil, fmt.Errorf("node config: peer[%d].forward[%d].listen: %w", i, j, err)
		}
		slot := listenSlot{proto: proto, addr: fwd.Listen}
		if fwd.Listen.Port() != 0 && seenListen[slot] {
			return nil, fmt.Errorf("node config: peer[%d].forward[%d].listen: duplicate %s address %s", i, j, proto, fwd.Listen)
		}
		seenListen[slot] = true
		if fwd.Target, err = transport.ResolveAddrPort(f.Target); err != nil {
			return nil, fmt.Errorf("node config: peer[%d].forward[%d].target: %w", i, j, err)
		}
		if fwd.Target.Port() == 0 {
			return nil, fmt.Errorf("node config: peer[%d].forward[%d].target: port must not be zero", i, j)
		}
		if fwd.Name == "" {
			fwd.Name = strconv.Itoa(j)
		}
		if len(fwd.Name) > maxUint8 {
			return nil, fmt.Errorf("node config: peer[%d].forward[%d]: name exceeds %d bytes", i, j, maxUint8)
		}
		if seenName[fwd.Name] {
			return nil, fmt.Errorf("node config: peer[%d].forward[%d]: duplicate rule name %q", i, j, fwd.Name)
		}
		if proto == wire.TransportTCP && !hasTCPPath {
			return nil, fmt.Errorf("node config: peer[%d].forward[%d]: tcp rule %q requires a tcp path in paths", i, j, fwd.Name)
		}
		seenName[fwd.Name] = true
		peer.Forwards = append(peer.Forwards, fwd)
	}
	// Ensure static Exchange header + Paths (including HTTP/TLS host) + Forwards leaves room inside a 1400B relayed frame.
	wireFwds := make([]wire.Forward, len(peer.Forwards))
	for j, fwd := range peer.Forwards {
		wireFwds[j] = wire.Forward{Name: fwd.Name, Proto: fwd.EffectiveProto(), Target: fwd.Target}
	}
	if wire.ExchangeStaticOverhead(buildWireProfiles(peer.Paths), wireFwds) > wire.MaxExchangePayload-32 {
		return nil, fmt.Errorf("node config: peer[%d]: forward rules exceed signaling packet MTU budget", i)
	}
	return peer, nil
}

func resolvePaths(raw []rawPath) ([]PathConfig, error) {
	if len(raw) == 0 {
		return []PathConfig{
			{Transport: wire.TransportUDP, Weight: 1},
			{Transport: wire.TransportTCP, Weight: 1},
		}, nil
	}
	type directSlot struct {
		tr   wire.Transport
		bind transport.BindSpec
	}
	seenDirect := make(map[directSlot]bool, len(raw))
	mergedObfs := make(map[wire.Transport]wire.ObfsConfig, 2)
	haveObfs := make(map[wire.Transport]bool, 2)

	out := make([]PathConfig, 0, len(raw))
	for i, entry := range raw {
		trName := strings.ToLower(strings.TrimSpace(entry.Transport))
		if len(entry.Via) > 0 || trName == "relay" {
			if trName != "" && trName != "relay" {
				return nil, fmt.Errorf("[%d]: transport %q cannot be combined with via", i, entry.Transport)
			}
			if len(entry.Via) == 0 || len(entry.Via) > wire.MaxRelayHops {
				return nil, fmt.Errorf("[%d].via: must specify 1 to %d relay hops", i, wire.MaxRelayHops)
			}
			if entry.Bind != "" || entry.Obfuscate != "" || entry.Host != "" {
				return nil, fmt.Errorf("[%d]: relay path cannot set bind, obfuscate, or host", i)
			}
			prio, weight, err := checkPrioWeight(i, entry.Priority, entry.Weight)
			if err != nil {
				return nil, err
			}
			wildcard := slices.ContainsFunc(entry.Via, func(s string) bool { return strings.TrimSpace(s) == "*" })
			if wildcard && len(entry.Via) > 1 {
				return nil, fmt.Errorf("[%d].via: wildcard \"*\" cannot be combined with explicit hops", i)
			}
			pc := PathConfig{
				Transport: wire.TransportRelay,
				Wildcard:  wildcard,
				Priority:  prio,
				Weight:    weight,
			}
			if !wildcard {
				pc.rawVia = slices.Clone(entry.Via)
			}
			out = append(out, pc)
			continue
		}

		var tr wire.Transport
		switch trName {
		case "udp":
			tr = wire.TransportUDP
		case "tcp":
			tr = wire.TransportTCP
		default:
			return nil, fmt.Errorf("[%d].transport: %q is not udp, tcp, or relay", i, entry.Transport)
		}

		var bind transport.BindSpec
		if strings.TrimSpace(entry.Bind) != "" {
			var err error
			bind, err = transport.ResolveBind(entry.Bind)
			if err != nil {
				return nil, fmt.Errorf("[%d].bind: %w", i, err)
			}
		}
		slot := directSlot{tr: tr, bind: bind}
		if seenDirect[slot] {
			return nil, fmt.Errorf("[%d]: duplicate %s path for bind %q", i, tr, entry.Bind)
		}
		seenDirect[slot] = true

		prio, weight, err := checkPrioWeight(i, entry.Priority, entry.Weight)
		if err != nil {
			return nil, err
		}

		var obfsCfg wire.ObfsConfig
		switch tr {
		case wire.TransportUDP:
			obfsCfg, err = wire.ParseUDPObfs(entry.Obfuscate, entry.Host)
		case wire.TransportTCP:
			obfsCfg, err = wire.ParseTCPObfs(entry.Obfuscate, entry.Host)
		}
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		if haveObfs[tr] {
			merged, err := wire.NegotiateObfs(mergedObfs[tr], obfsCfg)
			if err != nil {
				return nil, fmt.Errorf("[%d]: conflicting %s obfuscation across path entries: %w", i, tr, err)
			}
			mergedObfs[tr] = merged
		} else {
			haveObfs[tr] = true
			mergedObfs[tr] = obfsCfg
		}

		out = append(out, PathConfig{
			Transport: tr,
			Bind:      bind,
			Obfs:      obfsCfg,
			Priority:  prio,
			Weight:    weight,
		})
	}

	for i := range out {
		if out[i].Transport.IsDirect() {
			out[i].Obfs = mergedObfs[out[i].Transport]
		}
	}
	return out, nil
}

func deriveWANBinds(defaultBind transport.BindSpec, explicitDefault bool, peers []PeerConfig) ([]transport.BindSpec, error) {
	var binds []transport.BindSpec
	addOrMerge := func(spec transport.BindSpec) {
		for i, existing := range binds {
			if existing == spec {
				return
			}
			// Merge unspecified binds on the same interface and port (e.g. eth0/ipv6 + eth0/ipv4 -> dual-stack eth0).
			if existing.Iface == spec.Iface && existing.Addr.Addr().IsUnspecified() && spec.Addr.Addr().IsUnspecified() && existing.Addr.Port() == spec.Addr.Port() {
				if existing.Family != spec.Family {
					binds[i].Family = 0
					binds[i].Addr = netip.AddrPortFrom(netip.IPv6Unspecified(), existing.Addr.Port())
				}
				return
			}
			// Share a concrete-IP socket when one bind omits the port.
			if existing.Iface == spec.Iface && !existing.Addr.Addr().IsUnspecified() && existing.Addr.Addr() == spec.Addr.Addr() {
				if spec.Addr.Port() == 0 {
					return
				}
				if existing.Addr.Port() == 0 {
					binds[i].Addr = spec.Addr
					return
				}
			}
		}
		binds = append(binds, spec)
	}

	if explicitDefault {
		addOrMerge(defaultBind)
	}

	needsDefault := len(peers) == 0
	var defaultFam uint8
	seenWildcardFam := false
	for pi, peer := range peers {
		for pj, p := range peer.Paths {
			if !p.Transport.IsDirect() {
				continue
			}
			b := p.Bind
			isDedicated := b.Iface != "" || (b.Addr.IsValid() && (!b.Addr.Addr().IsUnspecified() || b.Addr.Port() != 0))
			if isDedicated {
				addOrMerge(b)
				continue
			}
			if explicitDefault && defaultBind.Family != 0 && b.Family != 0 && defaultBind.Family != b.Family {
				return nil, fmt.Errorf("node config: peer[%d].paths[%d].bind: %s conflicts with node.bind %s", pi, pj, b, defaultBind)
			}
			needsDefault = true
			if !seenWildcardFam {
				defaultFam = b.Family
				seenWildcardFam = true
			} else if defaultFam != b.Family {
				defaultFam = 0
			}
		}
	}

	if len(binds) == 0 {
		needsDefault = true
	}
	if needsDefault && !explicitDefault {
		addr := netip.IPv6Unspecified()
		if defaultFam == 4 {
			addr = netip.IPv4Unspecified()
		}
		addOrMerge(transport.BindSpec{Addr: netip.AddrPortFrom(addr, 0), Family: defaultFam})
	}
	return binds, nil
}

func checkPrioWeight(idx, priority, weight int) (uint8, uint8, error) {
	if priority < 0 || priority > maxUint8 {
		return 0, 0, fmt.Errorf("[%d].priority: must be between 0 and %d", idx, maxUint8)
	}
	if weight == 0 {
		weight = 1
	}
	if weight < 1 || weight > maxUint8 {
		return 0, 0, fmt.Errorf("[%d].weight: must be between 1 and %d", idx, maxUint8)
	}
	return uint8(priority), uint8(weight), nil
}

func resolveTuning(r rawTuning) (Tuning, error) {
	t := Tuning{
		Batch:        DefaultBatch,
		Readers:      DefaultReaders,
		RcvBuf:       DefaultRcvBuf,
		SndBuf:       DefaultSndBuf,
		Keepalive:    DefaultKeepalive,
		PunchTimeout: DefaultPunchTimeout,
	}
	if r.Batch < 0 || r.Batch > maxBatch {
		return t, fmt.Errorf("node config: tuning.batch must be zero or between 1 and %d", maxBatch)
	}
	if r.Batch > 0 {
		t.Batch = r.Batch
	}
	if r.Readers < 0 || r.Readers > maxReaders {
		return t, fmt.Errorf("node config: tuning.readers must be zero or between 1 and %d", maxReaders)
	}
	t.Readers = r.Readers
	var err error
	if r.RcvBuf != "" {
		if t.RcvBuf, err = ParseSize(r.RcvBuf); err != nil {
			return t, fmt.Errorf("node config: tuning.rcvbuf: %w", err)
		}
	}
	if r.SndBuf != "" {
		if t.SndBuf, err = ParseSize(r.SndBuf); err != nil {
			return t, fmt.Errorf("node config: tuning.sndbuf: %w", err)
		}
	}
	if r.Keepalive != "" {
		if t.Keepalive, err = time.ParseDuration(r.Keepalive); err != nil {
			return t, fmt.Errorf("node config: tuning.keepalive: %w", err)
		}
		if t.Keepalive <= 0 {
			return t, errors.New("node config: tuning.keepalive must be positive")
		}
	}
	if r.PunchTimeout != "" {
		if t.PunchTimeout, err = time.ParseDuration(r.PunchTimeout); err != nil {
			return t, fmt.Errorf("node config: tuning.punch_timeout: %w", err)
		}
		if t.PunchTimeout <= 0 {
			return t, errors.New("node config: tuning.punch_timeout must be positive")
		}
	}
	return t, nil
}

func ParseSize(s string) (int, error) {
	raw := strings.TrimSpace(s)
	upper := strings.ToUpper(raw)
	mult := 1
	for _, suf := range []struct {
		s string
		m int
	}{
		{"GIB", 1 << 30}, {"GB", 1 << 30}, {"G", 1 << 30},
		{"MIB", 1 << 20}, {"MB", 1 << 20}, {"M", 1 << 20},
		{"KIB", 1 << 10}, {"KB", 1 << 10}, {"K", 1 << 10},
	} {
		if strings.HasSuffix(upper, suf.s) {
			mult = suf.m
			raw = raw[:len(raw)-len(suf.s)]
			break
		}
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("%q is not a size", s)
	}
	if n < 0 {
		return 0, errors.New("size must not be negative")
	}
	if n > int(^uint(0)>>1)/mult {
		return 0, errors.New("size is too large")
	}
	return n * mult, nil
}
