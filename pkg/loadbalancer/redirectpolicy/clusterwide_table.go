// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/cilium/statedb"
	"github.com/cilium/statedb/index"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	lb "github.com/cilium/cilium/pkg/loadbalancer"
)

const (
	CCLRPTableName      = "clusterwide-lrps"
	CCLRPStateTableName = "clusterwide-lrp-state"
)

var (
	cclrpNameIndex = statedb.Index[*ClusterwideLocalRedirectPolicy, string]{
		Name: "name",
		FromObject: func(policy *ClusterwideLocalRedirectPolicy) index.KeySet {
			return index.NewKeySet(index.String(policy.Name))
		},
		FromKey: index.String,
		Unique:  true,
	}

	cclrpStateNameIndex = statedb.Index[*ClusterwideLocalRedirectPolicyState, string]{
		Name: "name",
		FromObject: func(state *ClusterwideLocalRedirectPolicyState) index.KeySet {
			return index.NewKeySet(index.String(state.Name))
		},
		FromKey: index.String,
		Unique:  true,
	}

	cclrpServiceIndex = statedb.Index[*ClusterwideLocalRedirectPolicy, lb.ServiceName]{
		Name: "service",
		FromObject: func(policy *ClusterwideLocalRedirectPolicy) index.KeySet {
			if policy.ServiceMatcher == nil {
				return index.EmptyKeySet
			}
			return index.NewKeySet(index.String(policy.ServiceMatcher.String()))
		},
		FromKey: index.Stringer[lb.ServiceName],
	}
	cclrpAddressIndex = statedb.Index[*ClusterwideLocalRedirectPolicy, netip.Addr]{
		Name: "address",
		FromObject: func(policy *ClusterwideLocalRedirectPolicy) index.KeySet {
			if policy.AddressMatcher == nil {
				return index.EmptyKeySet
			}
			return index.NewKeySet(index.String(policy.AddressMatcher.String()))
		},
		FromKey: func(addr netip.Addr) index.Key { return index.String(addr.String()) },
	}
	cclrpStateServiceIndex = statedb.Index[*ClusterwideLocalRedirectPolicyState, lb.ServiceName]{
		Name: "service",
		FromObject: func(state *ClusterwideLocalRedirectPolicyState) index.KeySet {
			if state.ServiceMatcher == nil {
				return index.EmptyKeySet
			}
			return index.NewKeySet(index.String(state.ServiceMatcher.String()))
		},
		FromKey: index.Stringer[lb.ServiceName],
	}
	cclrpStateAddressIndex = statedb.Index[*ClusterwideLocalRedirectPolicyState, cmtypes.AddrCluster]{
		Name: "address",
		FromObject: func(state *ClusterwideLocalRedirectPolicyState) index.KeySet {
			if state.AddressMatcher == nil {
				return index.EmptyKeySet
			}
			return index.NewKeySet(index.String(state.AddressMatcher.String()))
		},
		FromKey: func(addr cmtypes.AddrCluster) index.Key { return index.String(addr.Addr().String()) },
	}
)

func NewCCLRPTable(db *statedb.DB) (statedb.RWTable[*ClusterwideLocalRedirectPolicy], error) {
	return statedb.NewTable(db, CCLRPTableName, cclrpNameIndex, cclrpServiceIndex, cclrpAddressIndex)
}

func NewCCLRPStateTable(db *statedb.DB) (statedb.RWTable[*ClusterwideLocalRedirectPolicyState], error) {
	return statedb.NewTable(db, CCLRPStateTableName, cclrpStateNameIndex, cclrpStateServiceIndex, cclrpStateAddressIndex)
}

// ClusterwideLocalRedirectPolicyState is the computed per-node CCLRP plan.
// Service frontends remain owned by the load-balancer Writer and are not
// copied into this table; address matchers retain their configured address.
type ClusterwideLocalRedirectPolicyState struct {
	Name             string
	UID              string
	Generation       int64
	BackendNamespace string
	AddressMatcher   *netip.Addr
	ServiceMatcher   *lb.ServiceName
	Mappings         []ClusterwideLocalRedirectPolicyPortState
	Error            string
	Errors           []ClusterwideLocalRedirectPolicyError
}

type ClusterwideLocalRedirectPolicyErrorReason string

const (
	ClusterwideLRPServiceNotFound   ClusterwideLocalRedirectPolicyErrorReason = "service_not_found"
	ClusterwideLRPPortNotFound      ClusterwideLocalRedirectPolicyErrorReason = "port_not_found"
	ClusterwideLRPFrontendConflict  ClusterwideLocalRedirectPolicyErrorReason = "frontend_conflict"
	ClusterwideLRPApplyFailed       ClusterwideLocalRedirectPolicyErrorReason = "apply_failed"
	ClusterwideLRPSkipLBUnsupported ClusterwideLocalRedirectPolicyErrorReason = "skip_lb_unsupported"
)

type ClusterwideLocalRedirectPolicyError struct {
	Reason  ClusterwideLocalRedirectPolicyErrorReason
	Message string
}

func (err ClusterwideLocalRedirectPolicyError) Error() string { return err.Message }

type ClusterwideLocalRedirectPolicyPortState struct {
	Port        uint16
	TargetPort  uint16
	Protocol    lb.L4Type
	Frontends   []lb.L3n4Addr
	Backends    []lb.L3n4Addr
	Error       string
	ErrorReason ClusterwideLocalRedirectPolicyErrorReason
}

func (state *ClusterwideLocalRedirectPolicyState) TableHeader() []string {
	return []string{"Name", "BackendNamespace", "Matcher", "Mappings", "Error"}
}

func (state *ClusterwideLocalRedirectPolicyState) TableRow() []string {
	matcher := ""
	switch {
	case state.AddressMatcher != nil:
		matcher = "address=" + state.AddressMatcher.String()
	case state.ServiceMatcher != nil:
		matcher = "service=" + state.ServiceMatcher.String()
	}
	mappings := make([]string, len(state.Mappings))
	for i, mapping := range state.Mappings {
		frontendsByFamily := map[string][]lb.L3n4Addr{}
		for _, frontend := range mapping.Frontends {
			family := "IPv6"
			if !frontend.Addr().Is6() {
				family = "IPv4"
			}
			frontendsByFamily[family] = append(frontendsByFamily[family], frontend)
		}
		families := make([]string, 0, len(frontendsByFamily))
		for family := range frontendsByFamily {
			families = append(families, family)
		}
		sort.Strings(families)
		if len(families) == 0 {
			family := "unknown-family"
			if len(mapping.Backends) > 0 {
				family = "IPv6"
				if !mapping.Backends[0].Addr().Is6() {
					family = "IPv4"
				}
			}
			backendAddresses := formatCCLRPAddresses(mapping.Backends)
			mappings[i] = fmt.Sprintf("%d->%d/%s %s frontends=[] eligible-backends=[%s] error=%s",
				mapping.Port, mapping.TargetPort, mapping.Protocol, family, strings.Join(backendAddresses, ", "), mapping.Error)
			continue
		}
		familyMappings := make([]string, 0, len(families))
		for _, family := range families {
			frontends := frontendsByFamily[family]
			var backends []lb.L3n4Addr
			for _, backend := range mapping.Backends {
				if backend.Addr().Is6() == (family == "IPv6") {
					backends = append(backends, backend)
				}
			}
			familyMappings = append(familyMappings, fmt.Sprintf("%s frontends=[%s] backends=[%s]",
				family, strings.Join(formatCCLRPAddresses(frontends), ", "), strings.Join(formatCCLRPAddresses(backends), ", ")))
		}
		mappings[i] = fmt.Sprintf("%d->%d/%s %s error=%s",
			mapping.Port, mapping.TargetPort, mapping.Protocol, strings.Join(familyMappings, "; "), mapping.Error)
	}
	return []string{
		state.Name,
		state.BackendNamespace,
		matcher,
		strings.Join(mappings, "; "),
		state.Error,
	}
}

func formatCCLRPAddresses(addresses []lb.L3n4Addr) []string {
	formatted := make([]string, len(addresses))
	for i, address := range addresses {
		formatted[i] = address.StringWithProtocol()
	}
	return formatted
}

var (
	_ statedb.TableWritable = (*ClusterwideLocalRedirectPolicy)(nil)
	_ statedb.TableWritable = (*ClusterwideLocalRedirectPolicyState)(nil)
)
