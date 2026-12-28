// Package config resolves and validates the settings used by lastgasp serve.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/platform"
	"github.com/lanpus/lastgasp/internal/store"
)

// Settings contains only non-secret recorder settings. The UI token stays in its
// separate token file and is never part of the configuration or its display.
type Settings struct {
	Preset           string     `toml:"preset,omitempty"`
	DB               string     `toml:"db"`
	Addr             string     `toml:"addr"`
	Iface            string     `toml:"iface"`
	Timeout          Duration   `toml:"timeout"`
	GatewayInterval  Duration   `toml:"gateway_interval"`
	InternetInterval Duration   `toml:"internet_interval"`
	DNSInterval      Duration   `toml:"dns_interval"`
	AppInterval      Duration   `toml:"app_interval"`
	MonitorInterval  Duration   `toml:"monitor_interval"`
	Targets          []string   `toml:"targets"`
	AppTargets       []string   `toml:"app_targets"`
	PublicDNS        string     `toml:"public_dns"`
	DNSName          string     `toml:"dns_name"`
	NoICMP           bool       `toml:"no_icmp"`
	Budget           int        `toml:"budget"`
	Parallel         int        `toml:"parallel"`
	Capture          bool       `toml:"capture"`
	CaptureIface     string     `toml:"capture_iface"`
	CaptureProfile   string     `toml:"capture_profile"`
	CapturePromisc   bool       `toml:"capture_promiscuous"`
	CaptureDir       string     `toml:"capture_dir"`
	RingBytes        Bytes      `toml:"capture_ring_bytes"`
	RingAge          Duration   `toml:"capture_ring_age"`
	CaptureAfter     Duration   `toml:"capture_after"`
	RollingDisk      Bytes      `toml:"rolling_disk,omitempty"`
	SegmentSize      Bytes      `toml:"segment_size,omitempty"`
	NoUI             bool       `toml:"no_ui"`
	Retention        *Retention `toml:"retention,omitempty"`
}

// Retention remains advisory unless the operator explicitly enables it.
type Retention struct {
	Enforce      bool      `toml:"enforce,omitempty"`
	RawAge       *Duration `toml:"raw_age,omitempty"`
	RollupAge    *Duration `toml:"rollup_age,omitempty"`
	DiskBytes    *Bytes    `toml:"disk_bytes,omitempty"`
	ReserveBytes *Bytes    `toml:"reserve_bytes,omitempty"`
}

func (r *Retention) Policy() store.RetentionPolicy {
	p := store.RetentionPolicy{DiskBytes: 1 << 30, ReserveBytes: 256 << 20}
	if r.RawAge != nil {
		p.RawAge = time.Duration(*r.RawAge)
	}
	if r.RollupAge != nil {
		p.RollupAge = time.Duration(*r.RollupAge)
	}
	if r.DiskBytes != nil {
		p.DiskBytes = int64(*r.DiskBytes)
	}
	if r.ReserveBytes != nil {
		p.ReserveBytes = int64(*r.ReserveBytes)
	}
	return p
}

func Defaults() Settings {
	o := daemon.DefaultOptions()
	return Settings{
		DB:               o.DBPath,
		Addr:             daemon.DefaultAddr,
		Timeout:          Duration(o.Timeout),
		GatewayInterval:  Duration(o.IntervalGateway),
		InternetInterval: Duration(o.IntervalInternet),
		DNSInterval:      Duration(o.IntervalDNS),
		AppInterval:      Duration(o.IntervalApp),
		MonitorInterval:  Duration(o.MonitorInterval),
		Targets:          o.InternetTargets,
		AppTargets:       []string{},
		PublicDNS:        o.PublicResolver,
		DNSName:          o.DNSName,
		Budget:           o.BudgetPerMinute,
		Parallel:         o.MaxParallel,
		CaptureProfile:   o.Capture.Profile.String(),
		RingBytes:        Bytes(o.Capture.RingBytes),
		RingAge:          Duration(o.Capture.RingAge),
		CaptureAfter:     Duration(o.Capture.After),
	}
}

func DefaultPath() string {
	return platform.ConfigPath()
}

// Load treats an absent default file as an empty configuration. An explicit
// path must exist so a typo cannot silently start a different recorder.
func Load(path string, required bool) (Settings, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) && !required {
		return Defaults(), nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("config: %w", err)
	}
	defer file.Close()
	data, err := Read(file)
	if err != nil {
		return Settings{}, err
	}
	s, err := Parse(data)
	if db := os.Getenv("LASTGASP_DB"); db != "" {
		s.DB = db
	}
	return s, err
}

const maxSize = 1 << 20

func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(data) > maxSize {
		return nil, errors.New("config: file exceeds 1 MiB")
	}
	return data, nil
}

// Parse decodes saved settings before applying environment and flag overrides.
func Parse(data []byte) (Settings, error) {
	s := Defaults()
	// Read the preset first so every explicitly saved value wins, regardless
	// of its position in the file. Presets never grant capture consent.
	var header struct {
		Preset string `toml:"preset"`
	}
	if err := toml.Unmarshal(data, &header); err != nil {
		return Settings{}, decodeError(err)
	}
	switch header.Preset {
	case "", "custom":
	case "lightweight":
		s.RingBytes = 32 << 20
	case "balanced":
		s.RingBytes = 128 << 20
	case "advanced":
		s.RingBytes = 256 << 20
	default:
		return Settings{}, errors.New("config: preset must be lightweight, balanced, advanced or custom")
	}
	decoder := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields()
	if err := decoder.Decode(&s); err != nil {
		return Settings{}, decodeError(err)
	}
	return s, nil
}

// Never echo TOML source lines, which can contain accidentally pasted secrets.
func decodeError(err error) error {
	var unknown *toml.StrictMissingError
	if errors.As(err, &unknown) {
		key := strings.Join(unknown.Errors[0].Key(), ".")
		switch key {
		case "retention.incident_age":
			return fmt.Errorf("config: %s is unavailable until storage management is implemented", key)
		default:
			return fmt.Errorf("config: unknown setting %q", key)
		}
	}
	var invalid *toml.DecodeError
	if errors.As(err, &invalid) {
		line, col := invalid.Position()
		return fmt.Errorf("config: invalid TOML or setting at line %d, column %d", line, col)
	}
	return errors.New("config: invalid setting")
}

// DaemonOptions validates the effective settings without opening a database or
// binding an address. Both config commands use the same checks as serve.
func (s Settings) DaemonOptions() (daemon.Options, error) {
	var opts daemon.Options
	if r := s.Retention; r != nil {
		if r.RawAge == nil && r.RollupAge == nil {
			return opts, errors.New("config: retention requires raw_age or rollup_age")
		}
		if (r.RawAge != nil && *r.RawAge <= 0) || (r.RollupAge != nil && *r.RollupAge <= 0) {
			return opts, errors.New("config: retention ages must be positive")
		}
		p := r.Policy()
		if p.DiskBytes <= 0 || p.ReserveBytes <= 0 {
			return opts, errors.New("config: disk_bytes and reserve_bytes must be positive")
		}
		if r.Enforce {
			if r.RawAge != nil && p.RawAge < 10*time.Minute {
				return opts, errors.New("config: enforced raw_age must cover at least 10 minutes of detector context")
			}
			opts.Retention = &p
		}
	}
	if strings.TrimSpace(s.DB) == "" || strings.ContainsRune(s.DB, 0) {
		return opts, errors.New("config: db must be a valid nonempty path")
	}
	if err := CheckLoopbackAddr(s.Addr); err != nil {
		return opts, err
	}
	if len(s.Targets) == 0 {
		return opts, errors.New("config: targets must contain at least one TCP endpoint")
	}
	if _, err := netip.ParseAddr(s.PublicDNS); err != nil {
		return opts, errors.New("config: public_dns must be an IP address")
	}
	if strings.TrimSpace(s.DNSName) == "" {
		return opts, errors.New("config: dns_name must not be blank")
	}
	for _, targets := range [][]string{s.Targets, s.AppTargets} {
		for _, target := range targets {
			host, port, err := net.SplitHostPort(target)
			if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n@/") || port == "" {
				return opts, fmt.Errorf("invalid target %q: want host:port", target)
			}
			if n, err := net.LookupPort("tcp", port); err != nil || n == 0 {
				return opts, fmt.Errorf("invalid target %q: want a TCP port from 1 to 65535", target)
			}
		}
	}
	profile, err := capture.ParseProfile(s.CaptureProfile)
	if err != nil {
		return opts, err
	}
	if s.RollingDisk < 0 || s.SegmentSize < 0 || (s.RollingDisk == 0 && s.SegmentSize != 0) {
		return opts, errors.New("config: segment_size requires a positive rolling_disk budget")
	}
	if s.RollingDisk > 0 {
		if s.SegmentSize == 0 {
			s.SegmentSize = min(s.RollingDisk, 16<<20)
		}
		if s.SegmentSize < capture.MinSegmentBytes || s.SegmentSize > capture.MaxSegmentBytes || s.SegmentSize > s.RollingDisk {
			return opts, errors.New("config: segment_size must be 64 KiB to 64 MiB and fit rolling_disk")
		}
	}
	for _, setting := range []struct {
		name  string
		value int64
	}{
		{"budget", int64(s.Budget)}, {"parallel", int64(s.Parallel)},
		{"timeout", int64(s.Timeout)}, {"gateway_interval", int64(s.GatewayInterval)},
		{"internet_interval", int64(s.InternetInterval)}, {"dns_interval", int64(s.DNSInterval)},
		{"app_interval", int64(s.AppInterval)}, {"monitor_interval", int64(s.MonitorInterval)},
		{"capture_ring_bytes", int64(s.RingBytes)}, {"capture_ring_age", int64(s.RingAge)},
		{"capture_after", int64(s.CaptureAfter)},
	} {
		if setting.value <= 0 {
			return opts, fmt.Errorf("config: %s must be positive", setting.name)
		}
	}
	return daemon.Options{
		Retention:        opts.Retention,
		DBPath:           s.DB,
		Iface:            s.Iface,
		Timeout:          time.Duration(s.Timeout),
		IntervalGateway:  time.Duration(s.GatewayInterval),
		IntervalInternet: time.Duration(s.InternetInterval),
		IntervalDNS:      time.Duration(s.DNSInterval),
		IntervalApp:      time.Duration(s.AppInterval),
		MonitorInterval:  time.Duration(s.MonitorInterval),
		InternetTargets:  s.Targets,
		AppTargets:       s.AppTargets,
		PublicResolver:   s.PublicDNS,
		DNSName:          s.DNSName,
		NoICMP:           s.NoICMP,
		BudgetPerMinute:  s.Budget,
		MaxParallel:      s.Parallel,
		Capture: daemon.CaptureConfig{
			Enabled:      s.Capture,
			Interface:    s.CaptureIface,
			Profile:      profile,
			Promiscuous:  s.CapturePromisc,
			EvidenceDir:  s.CaptureDir,
			RingBytes:    int64(s.RingBytes),
			RingAge:      time.Duration(s.RingAge),
			After:        time.Duration(s.CaptureAfter),
			DiskBytes:    int64(s.RollingDisk),
			SegmentBytes: int64(s.SegmentSize),
		},
	}, nil
}

func CheckLoopbackAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return fmt.Errorf("invalid --addr %q: want host:port", addr)
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return fmt.Errorf("invalid --addr %q: invalid TCP port", addr)
	}
	if host != "localhost" {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.IsLoopback() {
			return fmt.Errorf("refusing to bind the API to %q: it only binds loopback (for example %s)", addr, daemon.DefaultAddr)
		}
	}
	return nil
}

type Duration time.Duration

func (d *Duration) UnmarshalText(text []byte) error {
	value, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(value)
	return nil
}

func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// Bytes accepts an integer byte count or a quoted quantity with binary units.
type Bytes int64

func (b *Bytes) UnmarshalText(text []byte) error {
	value := strings.TrimSpace(string(text))
	scale := int64(1)
	for _, unit := range []struct {
		suffix string
		scale  int64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(value, unit.suffix) {
			value = strings.TrimSpace(strings.TrimSuffix(value, unit.suffix))
			scale = unit.scale
			break
		}
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || n > (1<<63-1)/scale {
		return errors.New("want a positive byte count using B, KiB, MiB or GiB")
	}
	*b = Bytes(n * scale)
	return nil
}
