package main

import (
	"errors"
	"sync"

	"github.com/lanpus/lastgasp/internal/config"
)

// The binding accepts only typed settings for the fixed machine file.
// Filesystem permissions decide whether the signed-in user may save it.
type Settings struct {
	mu   sync.Mutex
	plan config.Plan
}

func (s *Settings) Load() (config.Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := config.Setup(config.DefaultPath())
	s.plan = p
	return p, err
}

func (s *Settings) Review(d config.Draft) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.plan.TOML = ""
	if s.plan.Path == "" {
		return "", errors.New("load settings first")
	}
	if err := s.plan.Review(d); err != nil {
		return "", err
	}
	return s.plan.TOML, nil
}

func (s *Settings) Save(preview string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if preview != s.plan.TOML {
		return errors.New("review the latest settings first")
	}
	if err := s.plan.Save(); err != nil {
		return err
	}
	s.plan = config.Plan{}
	return nil
}

func (s *Settings) Restore() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.plan = config.Plan{}
	return config.Restore(config.DefaultPath())
}
