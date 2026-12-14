package parserhost

import (
	"sync"
	"time"
)

// stopwatch calls expire once when it has been running for the budget in total. It starts stopped.
type stopwatch struct {
	mu      sync.Mutex
	left    time.Duration
	since   time.Time
	timer   *time.Timer
	fired   bool
	stopped bool
	expire  func()
}

func newStopwatch(budget time.Duration, expire func()) *stopwatch {
	return &stopwatch{left: budget, expire: expire}
}

func (s *stopwatch) run() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.fired || s.timer != nil {
		return
	}
	s.since = time.Now()
	var t *time.Timer
	t = time.AfterFunc(s.left, func() {
		s.mu.Lock()
		current := s.timer == t && !s.stopped
		if current {
			s.fired = true
		}
		s.mu.Unlock()
		if current {
			s.expire()
		}
	})
	s.timer = t
}

func (s *stopwatch) pause() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.halt()
}

func (s *stopwatch) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.halt()
	s.stopped = true
}

func (s *stopwatch) halt() {
	if s.timer == nil || s.fired {
		return
	}
	s.timer.Stop()
	s.timer = nil
	s.left = max(s.left-time.Since(s.since), 0)
}

func (s *stopwatch) expired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fired
}
