// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"testing"

	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"
)

func TestAddPendingInitializer(t *testing.T) {
	watches := statedb.NewWatchSet()
	pending := make(chan struct{})
	done := make(chan struct{})
	close(done)

	addPendingInitializer(watches, false, pending)
	addPendingInitializer(watches, true, done)
	require.True(t, watches.Has(pending))
	require.False(t, watches.Has(done))
}
