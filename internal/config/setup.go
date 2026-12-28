package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lanpus/lastgasp/internal/platform"
	"github.com/lanpus/lastgasp/internal/store"
	"github.com/pelletier/go-toml/v2"
)

type Draft struct {
	Preset, Mode, Interface, Targets, Apps, DNS string
	CaptureInterface                            string
	RAM, Disk, Segment, Reserve, History        int64
	Consent, Cleanup                            bool
}

type Plan struct {
	Draft            Draft
	Path, TOML       string
	Interfaces       []string
	FreeMiB          uint64
	MemoryMiB        uint64
	Recommendation   string
	FirstRun         bool
	CaptureAvailable bool
	CaptureIssue     string
	original         []byte
}

func Setup(path string) (Plan, error) {
	data, err := readExisting(path)
	if errors.Is(err, os.ErrNotExist) {
		data = []byte{}
	} else if err != nil {
		return Plan{}, err
	}
	s, err := Parse(data)
	if err != nil {
		return Plan{}, err
	}
	d := Draft{
		Preset: s.Preset, Mode: "health", Interface: s.Iface,
		CaptureInterface: s.CaptureIface,
		Targets:          strings.Join(s.Targets, ", "), Apps: strings.Join(s.AppTargets, ", "),
		DNS: s.DNSName, RAM: int64(s.RingBytes) >> 20, Disk: int64(s.RollingDisk) >> 20,
		Segment: int64(s.SegmentSize) >> 20, Reserve: 256, History: 90,
	}
	if d.Preset == "" {
		d.Preset = "custom"
	}
	if s.Capture {
		d.Mode = s.CaptureProfile
	}
	if s.Retention != nil {
		p := s.Retention.Policy()
		d.Cleanup = s.Retention.Enforce
		d.Reserve = p.ReserveBytes >> 20
		if p.RollupAge > 0 {
			d.History = int64(p.RollupAge / (24 * time.Hour))
		}
	}
	p := Plan{Path: path, Draft: d, original: data}
	if err := platform.CaptureAvailability(); err != nil {
		p.CaptureIssue = err.Error()
	} else {
		p.CaptureAvailable = true
	}
	p.FirstRun = len(data) == 0
	p.MemoryMiB = platform.MemoryMiB()
	if devices, err := net.Interfaces(); err == nil {
		for _, dev := range devices {
			p.Interfaces = append(p.Interfaces, dev.Name)
		}
	}
	dir := filepath.Dir(s.DB)
	for {
		if free, err := store.FreeSpace(dir); err == nil {
			p.FreeMiB = free >> 20
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if p.MemoryMiB > 0 && p.FreeMiB > 0 {
		p.Recommendation = "lightweight"
		if p.MemoryMiB >= 4096 && p.FreeMiB >= 4096 {
			p.Recommendation = "balanced"
		}
		if p.MemoryMiB >= 16384 && p.FreeMiB >= 20480 {
			p.Recommendation = "advanced"
		}
	}
	return p, nil
}

func endpoints(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
}

func (p *Plan) Review(d Draft) error {
	s, err := Parse(p.original)
	if err != nil {
		return err
	}
	for _, value := range []int64{d.RAM, d.Disk, d.Segment, d.Reserve} {
		if value < 0 || value > (1<<43)-1 {
			return errors.New("storage limits must be nonnegative MiB within range")
		}
	}
	s.Preset, s.Iface, s.DNSName = d.Preset, d.Interface, d.DNS
	s.Targets, s.AppTargets = endpoints(d.Targets), endpoints(d.Apps)
	s.Capture = d.Mode != "health"
	if s.Capture {
		if !p.CaptureAvailable && p.CaptureIssue != "" {
			return errors.New(p.CaptureIssue)
		}
		if !p.CaptureAvailable || !d.Consent || (d.Mode != "minimal" && d.Mode != "full") {
			return errors.New("packet capture requires platform support and explicit consent")
		}
		s.CaptureProfile = d.Mode
		s.CaptureIface = d.CaptureInterface
		if d.Disk > 0 && p.FreeMiB > 0 && uint64(d.Disk+d.Reserve) >= p.FreeMiB {
			return errors.New("rolling capture and reserve exceed available space")
		}
	}
	s.RingBytes, s.RollingDisk, s.SegmentSize = Bytes(d.RAM<<20), Bytes(d.Disk<<20), Bytes(d.Segment<<20)
	if d.Disk == 0 {
		s.SegmentSize = 0
	}
	if d.Cleanup {
		if d.History < 1 || d.History > 36500 || d.Reserve < 1 {
			return errors.New("choose 1 to 36500 days and a positive disk reserve")
		}
		if s.Retention == nil {
			s.Retention = &Retention{}
		}
		age, reserve := Duration(time.Duration(d.History)*24*time.Hour), Bytes(d.Reserve<<20)
		s.Retention.RollupAge, s.Retention.ReserveBytes = &age, &reserve
	}
	if s.Retention != nil {
		s.Retention.Enforce = d.Cleanup
	}
	if _, err := s.DaemonOptions(); err != nil {
		return err
	}
	data, err := toml.Marshal(s)
	if err != nil {
		return err
	}
	p.Draft, p.TOML = d, string(data)
	return nil
}

func (p Plan) Save() error {
	if p.TOML == "" {
		return errors.New("review settings before saving")
	}
	return update(p.Path, []byte(p.TOML), p.original)
}

func Restore(path string) error {
	data, err := readExisting(path + ".bak")
	if err != nil {
		return err
	}
	return Update(path, data)
}

func Preset(path, name string, apply bool) (string, error) {
	p, err := Setup(path)
	if err != nil {
		return "", err
	}
	s, err := Parse(p.original)
	if err != nil {
		return "", err
	}
	profile, err := Parse([]byte(fmt.Sprintf("preset = %q", name)))
	if err != nil || name == "custom" || name == "" {
		return "", errors.New("choose lightweight, balanced or advanced")
	}
	s.Preset, s.RingBytes = name, profile.RingBytes
	data, err := toml.Marshal(s)
	if err != nil {
		return "", err
	}
	if _, err := s.DaemonOptions(); err != nil {
		return "", err
	}
	if apply {
		err = update(path, data, p.original)
	}
	return string(data), err
}

func Estimate(bytes int64, rate float64) (string, error) {
	if math.IsNaN(rate) || rate <= 0 || rate > 1e15 || bytes < 0 {
		return "", errors.New("provide a positive retained byte rate and a nonnegative budget")
	}
	return fmt.Sprintf("Rolling history %.1f minutes. Daily writes %.2f GB at %.0f bytes/s, before overhead.", float64(bytes)/rate/60, rate*86400/1e9, rate), nil
}
