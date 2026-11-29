/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"testing"
	"time"
)

func TestActiveControlPlanePublicationHandoff(t *testing.T) {
	resetActiveControlPlanePublicationForTest(t)

	oldPlane := &ControlPlane{}
	newPlane := &ControlPlane{}

	oldPlane.publishActiveControlPlane()
	assertActiveControlPlane(t, oldPlane)

	newPlane.publishActiveControlPlane()
	assertActiveControlPlane(t, newPlane)
}

// A retiring generation unpublishes after its successor has already taken over.
// That late unpublish must not clear the successor, or process-wide lookups
// would report no active control plane while one is serving traffic.
func TestActiveControlPlaneStaleUnpublishKeepsSuccessor(t *testing.T) {
	resetActiveControlPlanePublicationForTest(t)

	oldPlane := &ControlPlane{}
	newPlane := &ControlPlane{}
	oldPlane.publishActiveControlPlane()
	newPlane.publishActiveControlPlane()

	oldPlane.unpublishActiveControlPlane()
	assertActiveControlPlane(t, newPlane)

	newPlane.unpublishActiveControlPlane()
	assertActiveControlPlane(t, nil)
}

func assertActiveControlPlane(t *testing.T, want *ControlPlane) {
	t.Helper()
	activeControlPlanePublication.mu.RLock()
	got := activeControlPlanePublication.plane.Load()
	activeControlPlanePublication.mu.RUnlock()
	if got != want {
		t.Fatalf("active control plane = %p, want %p", got, want)
	}
}

func resetActiveControlPlanePublicationForTest(t *testing.T) {
	t.Helper()
	activeControlPlanePublication.mu.Lock()
	previous := activeControlPlanePublication.plane.Swap(nil)
	previousOwners := activeControlPlanePublication.owners
	activeControlPlanePublication.owners = nil
	activeControlPlanePublication.mu.Unlock()
	t.Cleanup(func() {
		activeControlPlanePublication.mu.Lock()
		activeControlPlanePublication.plane.Store(previous)
		activeControlPlanePublication.owners = previousOwners
		activeControlPlanePublication.mu.Unlock()
	})
}

func TestActiveDNSControllerReleasesGateOnPanic(t *testing.T) {
	resetActiveControlPlanePublicationForTest(t)

	controller := &DnsController{dnsControllerStore: newDnsControllerStore()}
	plane := &ControlPlane{
		controlPlaneDNSRuntime: controlPlaneDNSRuntime{dnsController: controller},
		drainTracker:           newControlPlaneDrainTracker(),
	}
	plane.publishActiveControlPlane()

	func() {
		defer func() {
			if recovered := recover(); recovered == nil {
				t.Fatal("handler panic was not propagated")
			}
		}()
		_ = withActiveDNSController(nil, context.Background(), func(context.Context, *DnsController) error {
			panic("test handler panic")
		})
	}()

	if got := controller.handleInflight.Load(); got != 0 {
		t.Fatalf("handle inflight count = %d, want 0 after panic", got)
	}
	if got := plane.ActiveSessionCount(); got != 0 {
		t.Fatalf("active sessions = %d, want 0 after panic", got)
	}
}

func TestDNSQueryKeepsOriginalPlaneDrainingAcrossPublication(t *testing.T) {
	resetActiveControlPlanePublicationForTest(t)

	newPlane := func() *ControlPlane {
		return &ControlPlane{
			controlPlaneDNSRuntime: controlPlaneDNSRuntime{
				dnsController: &DnsController{dnsControllerStore: newDnsControllerStore()},
			},
			drainTracker: newControlPlaneDrainTracker(),
		}
	}
	old, next := newPlane(), newPlane()
	old.publishActiveControlPlane()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- withActiveDNSController(nil, ctx, func(_ context.Context, c *DnsController) error {
			if c != old.ActiveDnsController() {
				t.Error("in-flight query did not start on the old controller")
			}
			close(entered)
			select {
			case <-resume:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("old query did not enter: %v", err)
	case <-ctx.Done():
		t.Fatal("old query did not enter")
	}
	defer func() {
		close(resume)
		if err := <-done; err != nil {
			t.Errorf("old query failed: %v", err)
		}
		if got := old.ActiveSessionCount(); got != 0 {
			t.Errorf("old generation still holds %d drain tickets", got)
		}
	}()

	next.publishActiveControlPlane()
	if got := old.ActiveSessionCount(); got != 1 {
		t.Errorf("old generation has %d active sessions; it must keep the pending query alive", got)
	}
	select {
	case <-old.DrainIdleCh():
		t.Error("old generation is considered idle with a pending query")
	default:
	}
	if err := withActiveDNSController(nil, ctx, func(_ context.Context, c *DnsController) error {
		if c != next.ActiveDnsController() {
			t.Error("new query did not use the replacement controller")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDNSControllerReuseKeepsOriginalQueryContext(t *testing.T) {
	oldCtx, cancelOld := context.WithCancel(context.Background())
	defer cancelOld()
	nextCtx, cancelNext := context.WithCancel(context.Background())
	defer cancelNext()

	old, err := NewDnsController(nil, &DnsControllerOption{LifecycleContext: oldCtx})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = old.Close() })
	next, err := old.ReuseForReload(&DnsControllerOption{LifecycleContext: nextCtx}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if old.baseContext() != oldCtx {
		t.Error("a reused controller switched the old query to the successor lifecycle")
	}
	if next.baseContext() != nextCtx {
		t.Error("new queries do not use the replacement lifecycle")
	}
	if next.dnsControllerStore != old.dnsControllerStore {
		t.Error("reuse did not preserve the shared DNS cache")
	}
}

func TestDNSControllerReuseDoesNotPublishRetiredAnswer(t *testing.T) {
	old := newSemanticsController(t)
	option := &DnsControllerOption{NewCache: old.runtime().newCache}
	const cacheKey = "reload.example.com.:1|asis"
	epoch := old.cacheEpochSnapshot()
	next, err := old.ReuseForReload(option, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = next.storeResolvedResponse(dnsAResponseMsg("reload.example.com.", "203.0.113.2"), cacheKey, epoch); err != nil {
		t.Fatal(err)
	}
	want := storedEntry(t, next, cacheKey)
	if err = old.storeResolvedResponse(dnsAResponseMsg("reload.example.com.", "203.0.113.1"), cacheKey, epoch); err != nil {
		t.Fatal(err)
	}
	if got := storedEntry(t, next, cacheKey); got != want {
		t.Error("a retired query overwrote the successor's cached answer")
	}
}

func TestDNSControllerHandoffKeepsPublishedPlaneUntilCutover(t *testing.T) {
	resetActiveControlPlanePublicationForTest(t)

	newPlane := func() *ControlPlane {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		return &ControlPlane{
			ctx:          ctx,
			drainTracker: newControlPlaneDrainTracker(),
		}
	}
	old, next := newPlane(), newPlane()
	controller, err := NewDnsController(nil, old.dnsControllerOption())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = controller.Close() })
	old.dnsController = controller
	old.publishActiveControlPlane()

	if !next.ReuseDNSControllerFrom(old) || !next.SharesActiveDnsControllerWith(old) {
		t.Fatal("could not carry the previous DNS store into the prepared generation")
	}
	if err := withActiveDNSController(nil, nil, func(ctx context.Context, c *DnsController) error {
		if ctx != old.ctx || c.baseContext() != old.ctx {
			t.Error("a prepared DNS handoff served an unpublished generation")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := next.RestorePreparedDNSRuntimeForRollback(old, true, false); err != nil {
		t.Fatal(err)
	}
	if err := withActiveDNSController(nil, nil, func(ctx context.Context, c *DnsController) error {
		if ctx != old.ctx || c.baseContext() != old.ctx {
			t.Error("rollback did not restore the previous DNS runtime")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
