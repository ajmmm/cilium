// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/metrics/metric"
)

type clusterwideLRPMetrics struct {
	Policies             metric.Gauge
	PoliciesWithErrors   metric.Gauge
	PolicyErrorsTotal    metric.Counter
	PolicyErrorsByReason metric.Vec[metric.Gauge]
}

var clusterwideLRPErrorReasons = []ClusterwideLocalRedirectPolicyErrorReason{
	ClusterwideLRPServiceNotFound,
	ClusterwideLRPPortNotFound,
	ClusterwideLRPFrontendConflict,
	ClusterwideLRPApplyFailed,
	ClusterwideLRPSkipLBUnsupported,
}

func newClusterwideLRPMetrics() *clusterwideLRPMetrics {
	return &clusterwideLRPMetrics{
		Policies: metric.NewGauge(metric.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "clusterwide_redirect",
			Name:      "policies",
			Help:      "Number of clusterwide local redirect policies observed by this agent.",
		}),
		PoliciesWithErrors: metric.NewGauge(metric.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "clusterwide_redirect",
			Name:      "policies_with_errors",
			Help:      "Number of clusterwide local redirect policies with reconciliation errors on this agent.",
		}),
		PolicyErrorsTotal: metric.NewCounter(metric.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "clusterwide_redirect",
			Name:      "policy_errors_total",
			Help:      "Number of times a clusterwide local redirect policy entered an error state on this agent.",
		}),
		PolicyErrorsByReason: metric.NewGaugeVec(metric.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "clusterwide_redirect",
			Name:      "policy_errors",
			Help:      "Number of clusterwide local redirect policies with reconciliation errors by reason on this agent.",
		}, []string{"reason"}),
	}
}
