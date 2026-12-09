// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	lb "github.com/cilium/cilium/pkg/loadbalancer"
)

func TestClusterwideSkipLBUnsupportedDoesNotClaimLegacyFrontend(t *testing.T) {
	serviceName := lb.NewServiceName("test", "dns")
	address := netip.MustParseAddr("169.254.169.254")
	for _, tc := range []struct {
		name     string
		policy   *ClusterwideLocalRedirectPolicy
		lrp      *LocalRedirectPolicy
		frontend *lb.Frontend
	}{
		{
			name:     "service",
			policy:   &ClusterwideLocalRedirectPolicy{Name: "dns", ServiceMatcher: &serviceName, Ports: []clusterwideLocalRedirectPort{{Port: 53, TargetPort: 53, Protocol: lb.UDP}}},
			lrp:      &LocalRedirectPolicy{ServiceID: serviceName},
			frontend: &lb.Frontend{FrontendParams: lb.FrontendParams{ServiceName: serviceName, Type: lb.SVCTypeClusterIP, ServicePort: 53, Address: lb.NewL3n4Addr(lb.UDP, cmtypes.MustParseAddrCluster("10.96.0.10"), 53, lb.ScopeExternal)}},
		},
		{
			name:     "address",
			policy:   &ClusterwideLocalRedirectPolicy{Name: "metadata", AddressMatcher: &address, Ports: []clusterwideLocalRedirectPort{{Port: 80, TargetPort: 8080, Protocol: lb.TCP}}},
			lrp:      &LocalRedirectPolicy{},
			frontend: &lb.Frontend{FrontendParams: lb.FrontendParams{Type: lb.SVCTypeLocalRedirect, ServicePort: 80, Address: lb.NewL3n4Addr(lb.TCP, cmtypes.MustParseAddrCluster("169.254.169.254"), 80, lb.ScopeExternal)}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &cclrpController{p: cclrpControllerParams{NetNSCookieSupport: func() bool { return false }}}
			plans := c.compile([]*ClusterwideLocalRedirectPolicy{tc.policy}, nil, nil, nil, []*lb.Frontend{tc.frontend}, true)
			require.Len(t, plans, 1)
			require.Len(t, plans[0].state.Errors, 1)
			require.Equal(t, ClusterwideLRPSkipLBUnsupported, plans[0].state.Errors[0].Reason)
			require.False(t, cclrpClaimsFrontend([]*ClusterwideLocalRedirectPolicyState{plans[0].state}, tc.lrp, tc.frontend))
		})
	}
}

func TestClusterwideClaimRequiresUsableFrontendAndBackend(t *testing.T) {
	service := lb.NewServiceName("test", "dns")
	frontend4 := lb.NewL3n4Addr(lb.UDP, cmtypes.MustParseAddrCluster("10.96.0.10"), 53, lb.ScopeExternal)
	frontend6 := lb.NewL3n4Addr(lb.UDP, cmtypes.MustParseAddrCluster("fd00::10"), 53, lb.ScopeExternal)
	backend4 := lb.NewL3n4Addr(lb.UDP, cmtypes.MustParseAddrCluster("10.1.0.1"), 53, lb.ScopeExternal)
	frontend := &lb.Frontend{FrontendParams: lb.FrontendParams{Address: frontend4, ServicePort: 53}}
	lrp := &LocalRedirectPolicy{ServiceID: service}
	state := &ClusterwideLocalRedirectPolicyState{
		ServiceMatcher: &service,
		Mappings: []ClusterwideLocalRedirectPolicyPortState{{
			Port: 53, Protocol: lb.UDP, Frontends: []lb.L3n4Addr{frontend4}, Backends: []lb.L3n4Addr{backend4},
		}},
	}
	states := []*ClusterwideLocalRedirectPolicyState{state}
	require.True(t, cclrpClaimsFrontend(states, lrp, frontend))

	state.Mappings[0].Backends = nil
	require.False(t, cclrpClaimsFrontend(states, lrp, frontend))
	state.Mappings[0].Backends = []lb.L3n4Addr{backend4}
	state.Mappings[0].ErrorReason = ClusterwideLRPFrontendConflict
	require.False(t, cclrpClaimsFrontend(states, lrp, frontend))
	state.Mappings[0].ErrorReason = ""
	state.Errors = []ClusterwideLocalRedirectPolicyError{{Reason: ClusterwideLRPApplyFailed}}
	require.False(t, cclrpClaimsFrontend(states, lrp, frontend))
	state.Errors = nil
	frontend.Address = frontend6
	require.False(t, cclrpClaimsFrontend(states, lrp, frontend))

	backends := []lb.Backend{{Address: backend4}}
	require.True(t, hasBackendForFrontend(backends, frontend4))
	require.False(t, hasBackendForFrontend(backends, frontend6))
}
