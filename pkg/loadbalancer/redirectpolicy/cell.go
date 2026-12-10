// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/api/v1/server/restapi/service"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	k8sSynced "github.com/cilium/cilium/pkg/k8s/synced"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/loadbalancer"
	lb "github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/metrics/metric"
)

// Cell implements the processing of the CiliumLocalRedirectPolicy and
// CiliumClusterwideLocalRedirectPolicy CRDs.
// For each policy it creates a pseudo-service with suffix -local-redirect
// and associates to it all matching local pods as backends. The service
// frontends that are being redirected will then take the backends of the
// pseudo-service. CCLRPs keep their compiled per-node plan in a separate table.
var Cell = cell.Module(
	"local-redirect-policies",
	"Controllers for local redirect policies",

	ConfigCell,

	cell.Provide(
		// Provide Table[*LocalRedirectPolicy]. Used from replaceAPI.
		statedb.RWTable[*LocalRedirectPolicy].ToTable,
		// Provide the compiled per-node CCLRP state for inspection.
		statedb.RWTable[*ClusterwideLocalRedirectPolicyState].ToTable,

		// Wait for the CiliumLocalRedirectPolicy CRD when LRP is enabled.
		lrpCRDSyncResourceNames,

		// Provide the [lbmap.SkipLBMap]. Provided globally to register it.
		newSkipLBMap,

		// Provide the 'skiplbmap' command for inspecting SkipLBMap.
		newSkipLBMapCommand,

		// Provide the 'lrp/list' command for inspecting the LRP REST API model.
		newLRPListCommand,
		// Provide the 'lrp/clusterwide-list' command for inspecting compiled CCLRP state.
		newClusterwideLRPListCommand,
	),

	cell.ProvidePrivate(
		newLRPListerWatcher,
		newCCLRPListerWatcher,
		NewLRPTable,
		NewCCLRPTable,
		statedb.RWTable[*ClusterwideLocalRedirectPolicy].ToTable,
		NewCCLRPStateTable,
		newCCLRPController,
		newDesiredSkipLBTable,
	),

	cell.Invoke(
		// Reflect the CiliumLocalRedirectPolicy CRDs into Table[*LocalRedirectPolicy]
		registerLRPReflector,
		// Reflect CiliumClusterwideLocalRedirectPolicy CRDs into normalized intent.
		registerCCLRPReflector,
		// Compile CCLRP intent against local pods and apply redirects via the LB Writer.
		registerCCLRPController,

		// Register a controller to process the changes in the LRP, pod and frontend
		// tables.
		registerLRPController,

		// Register the SkipLBMap recnociler and the endpoint subscriber for pulling
		// pod netns cookies
		registerSkipLBReconciler,
	),

	metrics.Metric(newControllerMetrics),
	metrics.Metric(newClusterwideLRPMetrics),

	cell.Provide(lrpAPI, clusterwideLRPAPI),
)

// lrpCRDSyncResourceNames makes the agent wait for the CiliumLocalRedirectPolicy
// CRD to synchronise when LRP is enabled.
func lrpCRDSyncResourceNames(cfg Config) k8sSynced.CRDSyncResourceNamesOut {
	if !cfg.IsEnabled() {
		return k8sSynced.CRDSyncResourceNamesOut{}
	}
	return k8sSynced.NewCRDSyncResourceNamesOut(
		k8sSynced.CRDResourceName(ciliumv2.CLRPName),
		k8sSynced.CRDResourceName(ciliumv2alpha1.CCLRPName),
	)
}

func lrpAPI(
	db *statedb.DB,
	lrps statedb.Table[*LocalRedirectPolicy],
	frontends statedb.Table[*lb.Frontend],
	pods statedb.Table[k8sTables.LocalPod],
) service.GetLrpHandler {
	return &getLrpHandler{
		db:        db,
		lrps:      lrps,
		frontends: frontends,
		pods:      pods,
	}
}

func clusterwideLRPAPI(
	db *statedb.DB,
	states statedb.Table[*ClusterwideLocalRedirectPolicyState],
) service.GetClusterwideLRPHandler {
	return &getClusterwideLRPHandler{
		db:     db,
		states: states,
	}
}

type controllerMetrics struct {
	ControllerDuration metric.Histogram
}

func newControllerMetrics() controllerMetrics {
	return controllerMetrics{
		ControllerDuration: metric.NewHistogram(metric.HistogramOpts{
			Namespace: metrics.Namespace,
			Subsystem: "localredirectpolicy",
			Name:      "controller_duration_seconds",
			Help:      "Histogram of LocalRedirectPolicy processing times",
			// Use buckets in the 0.5ms-1.0s range.
			Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, 0.1, 0.25, 0.5, 1.0},
		}),
	}
}

type LRPMetrics interface {
	AddLRPConfig(loadbalancer.ServiceName)
	DelLRPConfig(loadbalancer.ServiceName)
}
