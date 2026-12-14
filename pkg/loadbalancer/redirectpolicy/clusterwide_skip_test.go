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

func TestClusterwideSkipLBUnsupported(t *testing.T) {
	serviceName := lb.NewServiceName("test", "dns")
	address := netip.MustParseAddr("169.254.169.254")
	for _, tc := range []struct {
		name     string
		policy   *ClusterwideLocalRedirectPolicy
		frontend *lb.Frontend
	}{
		{
			name:     "service",
			policy:   &ClusterwideLocalRedirectPolicy{Name: "dns", ServiceMatcher: &serviceName, Ports: []clusterwideLocalRedirectPort{{Port: 53, TargetPort: 53, Protocol: lb.UDP}}},
			frontend: &lb.Frontend{FrontendParams: lb.FrontendParams{ServiceName: serviceName, Type: lb.SVCTypeClusterIP, ServicePort: 53, Address: lb.NewL3n4Addr(lb.UDP, cmtypes.MustParseAddrCluster("10.96.0.10"), 53, lb.ScopeExternal)}},
		},
		{
			name:     "address",
			policy:   &ClusterwideLocalRedirectPolicy{Name: "metadata", AddressMatcher: &address, Ports: []clusterwideLocalRedirectPort{{Port: 80, TargetPort: 8080, Protocol: lb.TCP}}},
			frontend: &lb.Frontend{FrontendParams: lb.FrontendParams{Type: lb.SVCTypeLocalRedirect, ServicePort: 80, Address: lb.NewL3n4Addr(lb.TCP, cmtypes.MustParseAddrCluster("169.254.169.254"), 80, lb.ScopeExternal)}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &cclrpController{p: cclrpControllerParams{NetNSCookieSupport: func() bool { return false }}}
			plans := c.compile([]*ClusterwideLocalRedirectPolicy{tc.policy}, nil, nil, []*lb.Frontend{tc.frontend}, true)
			require.Len(t, plans, 1)
			require.Len(t, plans[0].state.Errors, 1)
			require.Equal(t, ClusterwideLRPSkipLBUnsupported, plans[0].state.Errors[0].Reason)
		})
	}
}
