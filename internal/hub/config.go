package hub

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

const (
	DefaultBufSize      = 4 << 20
	DefaultMaxSessions  = 4096
	DefaultRateLimitPPS = 200
	DefaultSessionTTL   = 120 * time.Second
)

type Config struct {
	Binds        []netip.AddrPort
	PrivateKey   *wire.PrivateKey
	Allow        []wire.PublicKey
	MaxSessions  int
	RateLimitPPS int
	SessionTTL   time.Duration
}

type Overrides struct {
	Bind    string
	Key     string
	KeyFile string
}

type rawHubFile struct {
	Hub struct {
		Bind         []string `toml:"bind"`
		KeyFile      string   `toml:"key_file"`
		Key          string   `toml:"key"`
		Allow        []string `toml:"allow"`
		MaxSessions  int      `toml:"max_sessions"`
		RateLimitPPS int      `toml:"rate_limit_pps"`
		SessionTTL   string   `toml:"session_ttl"`
	} `toml:"hub"`
}

func LoadConfig(path string, ov Overrides) (*Config, error) {
	var raw rawHubFile
	if path != "" {
		md, err := toml.DecodeFile(path, &raw)
		if err != nil {
			return nil, fmt.Errorf("hub config: %s: %w", path, err)
		}
		if unknown := md.Undecoded(); len(unknown) > 0 {
			names := make([]string, len(unknown))
			for i, k := range unknown {
				names[i] = k.String()
			}
			return nil, fmt.Errorf("hub config: %s: unknown field(s): %s", path, strings.Join(names, ", "))
		}
	}
	if ov.Bind != "" {
		raw.Hub.Bind = transport.SplitList(ov.Bind)
	}
	if ov.Key != "" {
		raw.Hub.Key, raw.Hub.KeyFile = ov.Key, ""
	} else if ov.KeyFile != "" {
		raw.Hub.Key, raw.Hub.KeyFile = "", ov.KeyFile
	}

	h := &Config{
		MaxSessions:  DefaultMaxSessions,
		RateLimitPPS: DefaultRateLimitPPS,
		SessionTTL:   DefaultSessionTTL,
	}
	key, err := wire.LoadPrivateKey(raw.Hub.Key, raw.Hub.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("hub config: %w", err)
	}
	h.PrivateKey = key

	if len(raw.Hub.Bind) == 0 {
		return nil, errors.New("hub config: hub.bind is required")
	}
	seenBind := make(map[netip.AddrPort]bool, len(raw.Hub.Bind))
	for _, b := range raw.Hub.Bind {
		ap, err := transport.ResolveAddrPort(b)
		if err != nil {
			return nil, fmt.Errorf("hub config: hub.bind: %w", err)
		}
		if seenBind[ap] {
			return nil, fmt.Errorf("hub config: hub.bind: duplicate address %s", ap)
		}
		seenBind[ap] = true
		h.Binds = append(h.Binds, ap)
	}
	seenAllow := make(map[wire.PublicKey]bool, len(raw.Hub.Allow))
	for i, a := range raw.Hub.Allow {
		pub, err := wire.ParsePublicKey(a)
		if err != nil {
			return nil, fmt.Errorf("hub config: hub.allow[%d]: %w", i, err)
		}
		if seenAllow[pub] {
			return nil, fmt.Errorf("hub config: hub.allow[%d]: duplicate key", i)
		}
		seenAllow[pub] = true
		h.Allow = append(h.Allow, pub)
	}
	if raw.Hub.MaxSessions < 0 {
		return nil, errors.New("hub config: hub.max_sessions must not be negative")
	}
	if raw.Hub.MaxSessions > 0 {
		h.MaxSessions = raw.Hub.MaxSessions
	}
	if raw.Hub.RateLimitPPS < 0 {
		return nil, errors.New("hub config: hub.rate_limit_pps must not be negative")
	}
	if raw.Hub.RateLimitPPS > 0 {
		h.RateLimitPPS = raw.Hub.RateLimitPPS
	}
	if raw.Hub.SessionTTL != "" {
		if h.SessionTTL, err = time.ParseDuration(raw.Hub.SessionTTL); err != nil {
			return nil, fmt.Errorf("hub config: hub.session_ttl: %w", err)
		}
		if h.SessionTTL < time.Millisecond {
			return nil, errors.New("hub config: hub.session_ttl must be at least 1ms")
		}
	}
	return h, nil
}
