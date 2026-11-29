/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import "sync"

var closedDrainIdleCh = func() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// controlPlaneDrainTracker tracks generation-owned sessions that should be
// allowed to drain during reload, including DNS queries that do not own a
// transport session in this generation.
type controlPlaneDrainTracker struct {
	mu     sync.Mutex
	active int
	idleCh chan struct{}
}

func newControlPlaneDrainTracker() *controlPlaneDrainTracker {
	return &controlPlaneDrainTracker{}
}

func (t *controlPlaneDrainTracker) beginWork() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.active++
	t.mu.Unlock()
}

func (t *controlPlaneDrainTracker) endWork() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.active--
	if t.active == 0 && t.idleCh != nil {
		close(t.idleCh)
		t.idleCh = nil
	}
}

func (t *controlPlaneDrainTracker) Acquire() func() {
	if t == nil {
		return func() {}
	}
	t.beginWork()
	var once sync.Once
	return func() { once.Do(t.endWork) }
}

func (t *controlPlaneDrainTracker) Count() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.active
}

func (t *controlPlaneDrainTracker) IdleCh() <-chan struct{} {
	if t == nil {
		return closedDrainIdleCh
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active == 0 {
		return closedDrainIdleCh
	}
	// Normal request accounting does not allocate a channel. Create the
	// notification only when retirement actually needs to wait.
	if t.idleCh == nil {
		t.idleCh = make(chan struct{})
	}
	return t.idleCh
}
