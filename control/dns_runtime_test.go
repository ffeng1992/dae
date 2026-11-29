/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPreparedDNSListenerReleasesHandoffHooks(t *testing.T) {
	hookErr := errors.New("handoff failed")
	for _, tc := range []struct {
		name      string
		delayed   bool
		reuse     bool
		reuseErr  error
		startErr  error
		cancel    bool
		wantErr   error
		wantReuse int
		wantStart int
	}{
		{name: "reuse", delayed: true, reuse: true, wantReuse: 1},
		{name: "start replacement", delayed: true, wantReuse: 1, wantStart: 1},
		{name: "reuse failed", delayed: true, reuseErr: hookErr, wantErr: hookErr, wantReuse: 1},
		{name: "start failed", delayed: true, startErr: hookErr, wantErr: hookErr, wantReuse: 1, wantStart: 1},
		{name: "warmup canceled", delayed: true, cancel: true, wantErr: context.Canceled},
		{name: "already active"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := controlPlaneDNSRuntime{delayDNSListenerStart: tc.delayed}
			if tc.cancel {
				r.dnsUpstreamAvailable = make(chan struct{})
				cancel()
			}
			var reused, started int
			r.setPreparedDNSReuseHook(func() error {
				reused++
				if tc.reuse {
					r.delayDNSListenerStart = false
				}
				return tc.reuseErr
			})
			r.setPreparedDNSStartHook(func() error {
				started++
				return tc.startErr
			})
			var cleanup []func() error
			err := r.startPreparedDNSListenerWithWarmupTimeout(ctx, &cleanup, nil, time.Second)
			if tc.wantErr == nil {
				require.NoError(t, err)
				require.False(t, r.delayDNSListenerStart)
				require.NoError(t, r.startPreparedDNSListenerWithWarmupTimeout(ctx, &cleanup, nil, time.Second))
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
			require.Equal(t, tc.wantReuse, reused)
			require.Equal(t, tc.wantStart, started)
			require.Nil(t, r.preparedDNSReuseHook)
			require.Nil(t, r.preparedDNSStartHook)
		})
	}
}
