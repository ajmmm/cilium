// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	"k8s.io/apimachinery/pkg/util/sets"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	k8sUtils "github.com/cilium/cilium/pkg/k8s/utils"
	ciliumLabels "github.com/cilium/cilium/pkg/labels"
	lb "github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/loadbalancer/reflectors"
	"github.com/cilium/cilium/pkg/loadbalancer/writer"
	"github.com/cilium/cilium/pkg/logging/logfields"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/source"
)

type cclrpControllerParams struct {
	cell.In

	Config             Config
	Log                *slog.Logger
	DB                 *statedb.DB
	Policies           statedb.Table[*ClusterwideLocalRedirectPolicy]
	LRPs               statedb.Table[*LocalRedirectPolicy]
	States             statedb.RWTable[*ClusterwideLocalRedirectPolicyState]
	SkipLB             statedb.RWTable[*desiredSkipLB]
	Pods               statedb.Table[k8sTables.LocalPod]
	Writer             *writer.Writer
	Metrics            *clusterwideLRPMetrics
	NetNSCookieSupport reflectors.HaveNetNSCookieSupport
}

type cclrpController struct {
	p          cclrpControllerParams
	skipLBInit func(statedb.WriteTxn)
}

func newCCLRPController(params cclrpControllerParams) *cclrpController {
	return &cclrpController{p: params}
}

func registerCCLRPController(g job.Group, controller *cclrpController) {
	if controller.p.Config.IsEnabled() {
		wtxn := controller.p.DB.WriteTxn(controller.p.SkipLB)
		controller.skipLBInit = controller.p.SkipLB.RegisterInitializer(wtxn, "clusterwide-lrp-controller")
		wtxn.Commit()
		g.Add(job.OneShot("clusterwide-lrp-controller", controller.run))
	}
}

func (c *cclrpController) run(ctx context.Context, health cell.Health) error {
	const waitTime = 100 * time.Millisecond
	const initializerName = "clusterwide-lrp-controller"

	lbInit := c.p.Writer.RegisterInitializer(initializerName)
	wtxn := c.p.DB.WriteTxn(c.p.States)
	stateInit := c.p.States.RegisterInitializer(wtxn, initializerName)
	wtxn.Commit()

	lastHealthError := ""
	watchSets := map[string]*statedb.WatchSet{}
	var closedWatches []<-chan struct{}
	var lastInputsInitialized bool
	for {
		wtxn := c.p.Writer.WriteTxn(c.p.States, c.p.LRPs, c.p.SkipLB)
		watchSet := statedb.NewWatchSet()
		policies, policiesWatch := c.p.Policies.AllWatch(wtxn)
		watchSet.Add(policiesWatch)

		policiesInitialized, policiesInitWatch := c.p.Policies.Initialized(wtxn)
		podsInitialized, podsInitWatch := c.p.Pods.Initialized(wtxn)
		servicesInitialized, servicesInitWatch := c.p.Writer.Services().Initialized(wtxn)
		frontendsInitialized, frontendsInitWatch := c.p.Writer.Frontends().Initialized(wtxn)
		addPendingInitializer(watchSet, policiesInitialized, policiesInitWatch)
		addPendingInitializer(watchSet, podsInitialized, podsInitWatch)
		addPendingInitializer(watchSet, servicesInitialized, servicesInitWatch)
		addPendingInitializer(watchSet, frontendsInitialized, frontendsInitWatch)
		inputsInitialized := servicesInitialized && frontendsInitialized
		initChanged := inputsInitialized != lastInputsInitialized
		lastInputsInitialized = inputsInitialized
		active := sets.New[string]()
		retry := false
		var reconciliationErrors []string
		var policiesWithErrors int
		var newErrors int
		policyErrorReasons := map[ClusterwideLocalRedirectPolicyErrorReason]int{}

		for policy := range policies {
			active.Insert(policy.Name)
			previous, _, found := c.p.States.Get(wtxn, cclrpStateNameIndex.Query(policy.Name))
			if !found {
				previous = nil
			}
			ws, watched := watchSets[policy.Name]
			if !watched || initChanged || ws.HasAny(closedWatches) || previous == nil {
				var plan *cclrpPlan
				var podList []k8sTables.LocalPod
				plan, podList, ws = c.compileWatched(wtxn, policy, inputsInitialized)
				if err := c.apply(wtxn, plan, previous); err != nil {
					plan.state.Error = appendError(plan.state.Error, err.Error())
					plan.state.Errors = append(plan.state.Errors, ClusterwideLocalRedirectPolicyError{Reason: ClusterwideLRPApplyFailed, Message: err.Error()})
					retry = true
					delete(watchSets, policy.Name)
					c.p.Log.Error("Failed to reconcile CCLRP", logfields.Name, policy.Name, logfields.Error, err)
				} else {
					watchSets[policy.Name] = ws
				}
				c.updateSkipLB(wtxn, plan, podList)
				if plan.state.Error != "" && (previous == nil || previous.UID != plan.state.UID || previous.Error == "") {
					newErrors++
				}
				c.insertState(wtxn, plan.state)
				previous = plan.state
			}
			watchSet.Merge(ws)
			if previous != nil && previous.Error != "" {
				policiesWithErrors++
				reasons := sets.New[ClusterwideLocalRedirectPolicyErrorReason]()
				for _, policyError := range previous.Errors {
					reasons.Insert(policyError.Reason)
				}
				for reason := range reasons {
					policyErrorReasons[reason]++
				}
				reconciliationErrors = append(reconciliationErrors, fmt.Sprintf("policy %s: %s", policy.Name, previous.Error))
			}
		}

		// Do not wait for frontends before completing our load-balancer
		// initializer: this controller is itself one of the frontend
		// initializers. Processing continues as other tables become ready.
		if lbInit != nil && policiesInitialized && podsInitialized {
			lbInit(wtxn)
			lbInit = nil
		}

		// The policy table may be only partially populated until its initial
		// sync completes. Defer cleanup of states absent from that partial view.
		if policiesInitialized {
			for state := range c.p.States.All(wtxn) {
				if active.Has(state.Name) {
					continue
				}
				if err := c.cleanupPolicy(wtxn, state); err != nil {
					retry = true
					reconciliationErrors = append(reconciliationErrors, fmt.Sprintf("policy %s cleanup: %s", state.Name, err))
					c.p.Log.Error("Failed to clean up CCLRP", logfields.Name, state.Name, logfields.Error, err)
					continue
				}
				c.removeSkipLBOwner(wtxn, clusterwideSkipLBOwner(state.Name))
				c.p.States.Delete(wtxn, state)
				delete(watchSets, state.Name)
			}
		}

		if stateInit != nil && policiesInitialized && podsInitialized && frontendsInitialized {
			stateInit(wtxn)
			stateInit = nil
		}
		if c.skipLBInit != nil && policiesInitialized && podsInitialized && frontendsInitialized {
			c.skipLBInit(wtxn)
			c.skipLBInit = nil
		}
		wtxn.Commit()
		c.p.Metrics.Policies.Set(float64(active.Len()))
		c.p.Metrics.PoliciesWithErrors.Set(float64(policiesWithErrors))
		c.p.Metrics.PolicyErrorsTotal.Add(float64(newErrors))
		for _, reason := range clusterwideLRPErrorReasons {
			c.p.Metrics.PolicyErrorsByReason.WithLabelValues(string(reason)).Set(float64(policyErrorReasons[reason]))
		}

		slices.Sort(reconciliationErrors)
		healthError := strings.Join(reconciliationErrors, "\n")
		if healthError != "" && healthError != lastHealthError {
			health.Degraded("Failed to reconcile CCLRPs", errors.New(healthError))
			lastHealthError = healthError
		} else if healthError == "" && lastHealthError != "" && policiesInitialized && podsInitialized && servicesInitialized && frontendsInitialized {
			health.OK("CCLRP reconciliation recovered")
			lastHealthError = ""
		}

		if retry {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(waitTime):
			}
			continue
		}
		var err error
		closedWatches, err = watchSet.Wait(ctx, waitTime)
		if err != nil {
			return err
		}
	}
}

type cclrpMappingPlan struct {
	policyName        string
	port              clusterwideLocalRedirectPort
	serviceName       lb.ServiceName
	backends          []lb.Backend
	frontends         []*lb.Frontend
	takeoverFrontends []*lb.Frontend
	frontendAddresses []lb.L3n4Addr
	error             *ClusterwideLocalRedirectPolicyError
}

type cclrpPlan struct {
	policy   *ClusterwideLocalRedirectPolicy
	state    *ClusterwideLocalRedirectPolicyState
	mappings []*cclrpMappingPlan
}

// compileWatched collects the inputs and potential competing claims for one
// policy. Queries also watch missing objects, so creation triggers a retry.
func (c *cclrpController) compileWatched(txn writer.WriteTxn, policy *ClusterwideLocalRedirectPolicy, initialized bool) (*cclrpPlan, []k8sTables.LocalPod, *statedb.WatchSet) {
	ws := statedb.NewWatchSet()
	_, _, watch, _ := c.p.Policies.GetWatch(txn, cclrpNameIndex.Query(policy.Name))
	ws.Add(watch)
	podIter, watch := c.p.Pods.PrefixWatch(txn, k8sTables.PodByName(policy.BackendNamespace, ""))
	ws.Add(watch)
	var pods []k8sTables.LocalPod
	for pod := range podIter {
		if pod.Namespace == policy.BackendNamespace {
			pods = append(pods, pod)
		}
	}

	policies := map[string]*ClusterwideLocalRedirectPolicy{policy.Name: policy}
	lrps := map[lb.ServiceName]*LocalRedirectPolicy{}
	services := map[lb.ServiceName]*lb.Service{}
	frontends := map[lb.L3n4Addr]*lb.Frontend{}
	addService := func(name lb.ServiceName) {
		svc, _, watch, found := c.p.Writer.Services().GetWatch(txn, lb.ServiceByName(name))
		ws.Add(watch)
		if found {
			services[name] = svc
		}
		matches, watch := c.p.Policies.ListWatch(txn, cclrpServiceIndex.Query(name))
		ws.Add(watch)
		for other := range matches {
			policies[other.Name] = other
		}
		legacy, watch := c.p.LRPs.ListWatch(txn, lrpServiceIndex.Query(name))
		ws.Add(watch)
		for lrp := range legacy {
			lrps[lrp.ID] = lrp
		}
	}
	addAddress := func(address lb.L3n4Addr) {
		matches, watch := c.p.Policies.ListWatch(txn, cclrpAddressIndex.Query(address.Addr()))
		ws.Add(watch)
		for other := range matches {
			policies[other.Name] = other
		}
		legacy, watch := c.p.LRPs.ListWatch(txn, lrpAddressIndex.Query(address))
		ws.Add(watch)
		for lrp := range legacy {
			lrps[lrp.ID] = lrp
		}
	}
	if policy.ServiceMatcher != nil {
		addService(*policy.ServiceMatcher)
		fes, watch := c.p.Writer.Frontends().ListWatch(txn, lb.FrontendByServiceName(*policy.ServiceMatcher))
		ws.Add(watch)
		for fe := range fes {
			if fe.Type != lb.SVCTypeClusterIP || !slices.ContainsFunc(policy.Ports, func(port clusterwideLocalRedirectPort) bool {
				return matchesCCLRPPort(fe, port)
			}) {
				continue
			}
			frontends[fe.Address] = fe
			addAddress(fe.Address)
		}
	} else {
		for _, port := range policy.Ports {
			address := lb.NewL3n4Addr(port.Protocol, cmtypes.AddrClusterFrom(*policy.AddressMatcher, 0), port.Port, lb.ScopeExternal)
			addAddress(address)
			fe, _, watch, found := c.p.Writer.Frontends().GetWatch(txn, lb.FrontendByAddress(address))
			ws.Add(watch)
			if found {
				frontends[fe.Address] = fe
				if fe.Type == lb.SVCTypeClusterIP {
					addService(fe.ServiceName)
				}
			}
		}
	}
	_, watch = c.p.SkipLB.ListWatch(txn, desiredSkipLBOwnerIndex.Query(clusterwideSkipLBOwner(policy.Name)))
	ws.Add(watch)
	for _, pod := range pods {
		if k8sUtils.GetLatestPodReadiness(pod.Status) != slim_corev1.ConditionTrue ||
			!policytypes.Matches(policy.LocalEndpointSelector, ciliumLabels.K8sSet(pod.Labels)) {
			continue
		}
		_, _, watch, _ := c.p.SkipLB.GetWatch(txn, desiredSkipLBPodIndex.Query(pod.Namespace+"/"+pod.Name))
		ws.Add(watch)
	}
	policyList := make([]*ClusterwideLocalRedirectPolicy, 0, len(policies))
	for _, p := range policies {
		policyList = append(policyList, p)
	}
	slices.SortFunc(policyList, func(a, b *ClusterwideLocalRedirectPolicy) int { return strings.Compare(a.Name, b.Name) })
	lrpList := make([]*LocalRedirectPolicy, 0, len(lrps))
	for _, lrp := range lrps {
		lrpList = append(lrpList, lrp)
	}
	serviceList := make([]*lb.Service, 0, len(services))
	for _, svc := range services {
		serviceList = append(serviceList, svc)
	}
	frontendList := make([]*lb.Frontend, 0, len(frontends))
	for _, fe := range frontends {
		frontendList = append(frontendList, fe)
	}
	for _, plan := range c.compile(policyList, lrpList, pods, serviceList, frontendList, initialized) {
		if plan.policy.Name == policy.Name {
			return plan, pods, ws
		}
	}
	panic("policy missing from its own compilation")
}

func (c *cclrpController) compile(
	policies []*ClusterwideLocalRedirectPolicy,
	lrps []*LocalRedirectPolicy,
	pods []k8sTables.LocalPod,
	services []*lb.Service,
	frontends []*lb.Frontend,
	serviceFrontendsInitialized bool,
) []*cclrpPlan {
	plans := make([]*cclrpPlan, 0, len(policies))
	claims := map[lb.L3n4Addr][]*cclrpMappingPlan{}
	frontendsByService := map[lb.ServiceName][]*lb.Frontend{}
	frontendsByAddress := map[lb.L3n4Addr]*lb.Frontend{}
	servicesByName := map[lb.ServiceName]*lb.Service{}
	lrpRedirectServices := sets.New[lb.ServiceName]()
	for _, lrp := range lrps {
		lrpRedirectServices.Insert(lrp.RedirectServiceName())
	}
	for _, service := range services {
		servicesByName[service.Name] = service
	}
	for _, frontend := range frontends {
		frontendsByService[frontend.ServiceName] = append(frontendsByService[frontend.ServiceName], frontend)
		frontendsByAddress[frontend.Address] = frontend
	}

	for _, policy := range policies {
		plan := c.compilePolicy(policy, pods)
		plans = append(plans, plan)
		if policy.ServiceMatcher != nil && serviceFrontendsInitialized {
			if _, found := servicesByName[*policy.ServiceMatcher]; !found {
				for _, mapping := range plan.mappings {
					mapping.error = &ClusterwideLocalRedirectPolicyError{Reason: ClusterwideLRPServiceNotFound, Message: fmt.Sprintf("service %s not found", *policy.ServiceMatcher)}
				}
			}
		}

		for _, mapping := range plan.mappings {
			if policy.AddressMatcher != nil {
				frontendAddress := lb.NewL3n4Addr(mapping.port.Protocol, cmtypes.AddrClusterFrom(*policy.AddressMatcher, 0), mapping.port.Port, lb.ScopeExternal)
				mapping.frontendAddresses = append(mapping.frontendAddresses, frontendAddress)
				if existing := frontendsByAddress[frontendAddress]; existing != nil &&
					(existing.Type != lb.SVCTypeLocalRedirect ||
						(!existing.ServiceName.Equal(mapping.serviceName) && !lrpRedirectServices.Has(existing.ServiceName))) {
					mapping.error = &ClusterwideLocalRedirectPolicyError{Reason: ClusterwideLRPFrontendConflict, Message: fmt.Sprintf("address %s is owned by service %s", frontendAddress.StringWithProtocol(), existing.ServiceName)}
				} else if existing != nil && lrpRedirectServices.Has(existing.ServiceName) {
					mapping.takeoverFrontends = append(mapping.takeoverFrontends, existing)
				}
				claims[frontendAddress] = append(claims[frontendAddress], mapping)
				continue
			}

			for _, frontend := range frontendsByService[*policy.ServiceMatcher] {
				if frontend.Type != lb.SVCTypeClusterIP || !matchesCCLRPPort(frontend, mapping.port) {
					continue
				}
				mapping.frontends = append(mapping.frontends, frontend)
				mapping.frontendAddresses = append(mapping.frontendAddresses, frontend.Address)
				if frontend.RedirectTo != nil && !frontend.RedirectTo.Equal(mapping.serviceName) && !lrpRedirectServices.Has(*frontend.RedirectTo) {
					mapping.error = &ClusterwideLocalRedirectPolicyError{Reason: ClusterwideLRPFrontendConflict, Message: fmt.Sprintf("frontend %s is already redirected to service %s", frontend.Address.StringWithProtocol(), *frontend.RedirectTo)}
				} else if frontend.RedirectTo != nil && lrpRedirectServices.Has(*frontend.RedirectTo) {
					mapping.takeoverFrontends = append(mapping.takeoverFrontends, frontend)
				}
				claims[frontend.Address] = append(claims[frontend.Address], mapping)
			}
			if len(mapping.frontends) == 0 && serviceFrontendsInitialized {
				if _, found := servicesByName[*policy.ServiceMatcher]; found {
					mapping.error = &ClusterwideLocalRedirectPolicyError{Reason: ClusterwideLRPPortNotFound, Message: fmt.Sprintf("service %s has no frontend for port %d/%s", *policy.ServiceMatcher, mapping.port.Port, mapping.port.Protocol)}
				}
			}
		}
	}

	for frontend, frontendClaims := range claims {
		if len(frontendClaims) < 2 {
			continue
		}
		policyNames := sets.New[string]()
		for _, mapping := range frontendClaims {
			policyNames.Insert(mapping.policyName)
		}
		names := policyNames.UnsortedList()
		slices.Sort(names)
		err := fmt.Sprintf("frontend %s is claimed by multiple CCLRPs: %s", frontend.StringWithProtocol(), strings.Join(names, ", "))
		for _, mapping := range frontendClaims {
			mapping.error = &ClusterwideLocalRedirectPolicyError{Reason: ClusterwideLRPFrontendConflict, Message: err}
		}
	}

	for _, plan := range plans {
		for _, mapping := range plan.mappings {
			if !c.p.NetNSCookieSupport() {
				mapping.error = &ClusterwideLocalRedirectPolicyError{Reason: ClusterwideLRPSkipLBUnsupported, Message: "network namespace cookies are unavailable; CCLRP loop prevention requires kernel support"}
			}
			slices.SortFunc(mapping.frontendAddresses, func(a, b lb.L3n4Addr) int {
				return strings.Compare(a.StringWithProtocol(), b.StringWithProtocol())
			})
			plan.state.Mappings = append(plan.state.Mappings, compileCCLRPMappingStates(mapping)...)
			if mapping.error != nil {
				plan.state.Error = appendError(plan.state.Error, mapping.error.Message)
				if !slices.Contains(plan.state.Errors, *mapping.error) {
					plan.state.Errors = append(plan.state.Errors, *mapping.error)
				}
			}
		}
	}

	return plans
}

func compileCCLRPMappingStates(mapping *cclrpMappingPlan) []ClusterwideLocalRedirectPolicyPortState {
	var errorMessage string
	var errorReason ClusterwideLocalRedirectPolicyErrorReason
	if mapping.error != nil {
		errorMessage, errorReason = mapping.error.Message, mapping.error.Reason
	}
	backends := make([]lb.L3n4Addr, len(mapping.backends))
	families := map[bool]struct{}{}
	for i, backend := range mapping.backends {
		backends[i] = backend.Address
		families[backend.Address.Addr().Is6()] = struct{}{}
	}
	for _, frontend := range mapping.frontendAddresses {
		families[frontend.Addr().Is6()] = struct{}{}
	}
	if len(families) == 0 {
		return []ClusterwideLocalRedirectPolicyPortState{{
			Port: mapping.port.Port, TargetPort: mapping.port.TargetPort,
			Protocol: mapping.port.Protocol, Error: errorMessage, ErrorReason: errorReason,
		}}
	}

	// Keep each address family in its own state entry so a frontend is never
	// displayed alongside backends that cannot serve it.
	result := make([]ClusterwideLocalRedirectPolicyPortState, 0, len(families))
	for _, isIPv6 := range []bool{false, true} {
		if _, found := families[isIPv6]; !found {
			continue
		}
		state := ClusterwideLocalRedirectPolicyPortState{
			Port: mapping.port.Port, TargetPort: mapping.port.TargetPort,
			Protocol: mapping.port.Protocol, Error: errorMessage, ErrorReason: errorReason,
		}
		for _, frontend := range mapping.frontendAddresses {
			if frontend.Addr().Is6() == isIPv6 {
				state.Frontends = append(state.Frontends, frontend)
			}
		}
		for _, backend := range backends {
			if backend.Addr().Is6() == isIPv6 {
				state.Backends = append(state.Backends, backend)
			}
		}
		result = append(result, state)
	}
	return result
}

func (c *cclrpController) compilePolicy(policy *ClusterwideLocalRedirectPolicy, pods []k8sTables.LocalPod) *cclrpPlan {
	state := &ClusterwideLocalRedirectPolicyState{
		Name:             policy.Name,
		UID:              string(policy.UID),
		Generation:       policy.Generation,
		BackendNamespace: policy.BackendNamespace,
	}
	if policy.AddressMatcher != nil {
		address := *policy.AddressMatcher
		state.AddressMatcher = &address
	}
	if policy.ServiceMatcher != nil {
		service := *policy.ServiceMatcher
		state.ServiceMatcher = &service
	}

	plan := &cclrpPlan{policy: policy, state: state}
	for _, port := range policy.Ports {
		mapping := &cclrpMappingPlan{
			policyName:  policy.Name,
			port:        port,
			serviceName: cclrpMappingServiceName(policy.Name, port),
		}
		backends := map[lb.L3n4Addr]lb.Backend{}
		for _, pod := range pods {
			if pod.Namespace != policy.BackendNamespace ||
				k8sUtils.GetLatestPodReadiness(pod.Status) != slim_corev1.ConditionTrue ||
				!policytypes.Matches(policy.LocalEndpointSelector, ciliumLabels.K8sSet(pod.Labels)) {
				continue
			}
			for _, ip := range localPodIPs(pod) {
				address := lb.NewL3n4Addr(port.Protocol, cmtypes.AddrClusterFrom(ip, 0), port.TargetPort, lb.ScopeExternal)
				backends[address] = lb.Backend{Address: address, State: lb.BackendStateActive}
			}
		}
		for _, backend := range backends {
			mapping.backends = append(mapping.backends, backend)
		}
		slices.SortFunc(mapping.backends, func(a, b lb.Backend) int {
			return strings.Compare(a.Address.StringWithProtocol(), b.Address.StringWithProtocol())
		})
		plan.mappings = append(plan.mappings, mapping)
	}
	return plan
}

func localPodIPs(pod k8sTables.LocalPod) []netip.Addr {
	seen := map[netip.Addr]struct{}{}
	ips := make([]netip.Addr, 0, len(pod.Status.PodIPs)+1)
	appendIP := func(raw string) {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.IsValid() {
			return
		}
		if _, found := seen[ip]; found {
			return
		}
		seen[ip] = struct{}{}
		ips = append(ips, ip)
	}
	for _, podIP := range pod.Status.PodIPs {
		appendIP(podIP.IP)
	}
	if len(ips) == 0 {
		appendIP(pod.Status.PodIP)
	}
	return ips
}

func (c *cclrpController) apply(wtxn writer.WriteTxn, plan *cclrpPlan, previous *ClusterwideLocalRedirectPolicyState) error {
	activeMappings := map[string]struct{}{}
	for _, mapping := range plan.mappings {
		activeMappings[cclrpPortKey(mapping.port.Port, mapping.port.Protocol)] = struct{}{}
	}
	if previous != nil {
		for _, mapping := range previous.Mappings {
			if _, found := activeMappings[cclrpPortKey(mapping.Port, mapping.Protocol)]; found {
				continue
			}
			oldPort := clusterwideLocalRedirectPort{Port: mapping.Port, Protocol: mapping.Protocol}
			if err := c.cleanupMapping(wtxn, cclrpMappingServiceName(plan.policy.Name, oldPort)); err != nil {
				return fmt.Errorf("remove stale mapping %s: %w", oldPort, err)
			}
		}
	}

	for _, mapping := range plan.mappings {
		service := &lb.Service{
			Name:             mapping.serviceName,
			Source:           source.Kubernetes,
			ExtTrafficPolicy: lb.SVCTrafficPolicyCluster,
			IntTrafficPolicy: lb.SVCTrafficPolicyCluster,
		}
		if _, err := c.p.Writer.UpsertService(wtxn, service); err != nil {
			return fmt.Errorf("upsert pseudo service: %w", err)
		}
		backends := mapping.backends
		if mapping.error != nil {
			backends = nil
		}
		backendsChanged, err := c.setBackendsIfChanged(wtxn, mapping.serviceName, backends)
		if err != nil {
			return fmt.Errorf("set pseudo service backends: %w", err)
		}
		if backendsChanged && plan.policy.ServiceMatcher != nil {
			if err := c.p.Writer.RefreshFrontends(wtxn, *plan.policy.ServiceMatcher); err != nil {
				return fmt.Errorf("refresh redirected Service frontends: %w", err)
			}
		}

		if plan.policy.AddressMatcher != nil {
			c.clearRedirects(wtxn, mapping.serviceName)
			if mapping.error == nil && hasBackendForFrontend(backends, mapping.frontendAddresses[0]) {
				for _, frontend := range mapping.takeoverFrontends {
					current, _, found := c.p.Writer.Frontends().Get(wtxn, lb.FrontendByAddress(frontend.Address))
					if found && current.ServiceName.Equal(frontend.ServiceName) {
						c.p.Writer.DeleteFrontend(wtxn, frontend.Address)
					}
				}
			}
			var frontends []lb.FrontendParams
			if mapping.error == nil && hasBackendForFrontend(backends, mapping.frontendAddresses[0]) {
				address := lb.NewL3n4Addr(mapping.port.Protocol, cmtypes.AddrClusterFrom(*plan.policy.AddressMatcher, 0), mapping.port.Port, lb.ScopeExternal)
				frontends = append(frontends, lb.FrontendParams{
					Address:     address,
					Type:        lb.SVCTypeLocalRedirect,
					ServiceName: mapping.serviceName,
					ServicePort: mapping.port.Port,
				})
			}
			if err := c.p.Writer.UpsertServiceAndFrontends(wtxn, service, frontends...); err != nil {
				return fmt.Errorf("upsert address matcher frontend: %w", err)
			}
			continue
		}

		c.removePseudoFrontends(wtxn, mapping.serviceName)
		matching := map[lb.L3n4Addr]struct{}{}
		for _, frontend := range mapping.frontends {
			matching[frontend.Address] = struct{}{}
			if mapping.error != nil || !hasBackendForFrontend(backends, frontend.Address) {
				if frontend.RedirectTo != nil && frontend.RedirectTo.Equal(mapping.serviceName) {
					c.p.Writer.SetRedirectTo(wtxn, frontend, nil)
				}
				continue
			}
			legacyOwner := slices.ContainsFunc(mapping.takeoverFrontends, func(previous *lb.Frontend) bool {
				return previous.Address == frontend.Address && previous.RedirectTo != nil && frontend.RedirectTo != nil && previous.RedirectTo.Equal(*frontend.RedirectTo)
			})
			if frontend.RedirectTo == nil || frontend.RedirectTo.Equal(mapping.serviceName) || legacyOwner {
				c.p.Writer.SetRedirectTo(wtxn, frontend, &mapping.serviceName)
			}
		}
		for frontend := range c.p.Writer.Frontends().All(wtxn) {
			if frontend.RedirectTo == nil || !frontend.RedirectTo.Equal(mapping.serviceName) {
				continue
			}
			if _, found := matching[frontend.Address]; !found {
				c.p.Writer.SetRedirectTo(wtxn, frontend, nil)
			}
		}
	}
	return nil
}

func hasBackendForFrontend(backends []lb.Backend, frontend lb.L3n4Addr) bool {
	return slices.ContainsFunc(backends, func(backend lb.Backend) bool {
		return backend.Address.Addr().Is6() == frontend.Addr().Is6()
	})
}

// updateSkipLB records only frontends that this policy currently redirects and
// only for selected pods with a backend address in the frontend's family.
func (c *cclrpController) updateSkipLB(wtxn writer.WriteTxn, plan *cclrpPlan, pods []k8sTables.LocalPod) {
	owner := clusterwideSkipLBOwner(plan.policy.Name)
	desired := make(map[string]sets.Set[lb.L3n4Addr])
	for _, mapping := range plan.mappings {
		if mapping.error != nil {
			continue
		}
		backendIPs := sets.New[netip.Addr]()
		for _, backend := range mapping.backends {
			backendIPs.Insert(backend.Address.Addr())
		}
		for _, address := range mapping.frontendAddresses {
			frontend, _, found := c.p.Writer.Frontends().Get(wtxn, lb.FrontendByAddress(address))
			if !found {
				continue
			}
			if plan.policy.AddressMatcher != nil {
				if frontend.Type != lb.SVCTypeLocalRedirect || !frontend.ServiceName.Equal(mapping.serviceName) {
					continue
				}
			} else if frontend.RedirectTo == nil || !frontend.RedirectTo.Equal(mapping.serviceName) {
				continue
			}
			for _, pod := range pods {
				if pod.Namespace != plan.policy.BackendNamespace ||
					k8sUtils.GetLatestPodReadiness(pod.Status) != slim_corev1.ConditionTrue ||
					!policytypes.Matches(plan.policy.LocalEndpointSelector, ciliumLabels.K8sSet(pod.Labels)) {
					continue
				}
				for _, ip := range localPodIPs(pod) {
					if ip.Is6() != address.Addr().Is6() || !backendIPs.Has(ip) {
						continue
					}
					name := pod.Namespace + "/" + pod.Name
					if desired[name] == nil {
						desired[name] = sets.New[lb.L3n4Addr]()
					}
					desired[name].Insert(address)
					break
				}
			}
		}
	}

	for row := range c.p.SkipLB.List(wtxn, desiredSkipLBOwnerIndex.Query(owner)) {
		if _, found := desired[row.PodNamespacedName]; !found {
			c.deleteSkipLBContribution(wtxn, row, owner)
		}
	}
	for podName, addresses := range desired {
		row, _, found := c.p.SkipLB.Get(wtxn, desiredSkipLBPodIndex.Query(podName))
		if found {
			row = row.clone()
		} else {
			row = newDesiredSkipLB(podName)
		}
		frontends := addresses.UnsortedList()
		slices.SortFunc(frontends, func(a, b lb.L3n4Addr) int {
			return strings.Compare(a.StringWithProtocol(), b.StringWithProtocol())
		})
		if slices.Equal(row.SkipRedirectForFrontends[owner], frontends) {
			continue
		}
		row.SkipRedirectForFrontends = maps.Clone(row.SkipRedirectForFrontends)
		if row.SkipRedirectForFrontends == nil {
			row.SkipRedirectForFrontends = make(map[skipLBOwner][]lb.L3n4Addr)
		}
		row.SkipRedirectForFrontends[owner] = frontends
		if row.NetnsCookie != nil {
			row.Status = reconciler.StatusPending()
		}
		c.p.SkipLB.Insert(wtxn, row)
	}
}

func (c *cclrpController) removeSkipLBOwner(wtxn writer.WriteTxn, owner skipLBOwner) {
	for row := range c.p.SkipLB.List(wtxn, desiredSkipLBOwnerIndex.Query(owner)) {
		c.deleteSkipLBContribution(wtxn, row, owner)
	}
}

func (c *cclrpController) deleteSkipLBContribution(wtxn writer.WriteTxn, row *desiredSkipLB, owner skipLBOwner) {
	row = row.clone()
	row.SkipRedirectForFrontends = maps.Clone(row.SkipRedirectForFrontends)
	delete(row.SkipRedirectForFrontends, owner)
	if row.NetnsCookie != nil {
		row.Status = reconciler.StatusPending()
	}
	c.p.SkipLB.Insert(wtxn, row)
}

func matchesCCLRPPort(frontend *lb.Frontend, port clusterwideLocalRedirectPort) bool {
	return frontend.ServicePort == port.Port && frontend.Address.Protocol() == port.Protocol
}

func (c *cclrpController) setBackendsIfChanged(wtxn writer.WriteTxn, serviceName lb.ServiceName, desired []lb.Backend) (bool, error) {
	desiredSet := make(map[lb.L3n4Addr]struct{}, len(desired))
	for _, backend := range desired {
		desiredSet[backend.Address] = struct{}{}
	}
	currentSet := map[lb.L3n4Addr]struct{}{}
	backends, _ := lb.ListBackendsByServiceName(wtxn, c.p.Writer.Backends(), serviceName)
	for backend := range backends {
		if backend.Source == source.Kubernetes && backend.ClusterID == writer.LocalClusterID {
			currentSet[backend.Address] = struct{}{}
		}
	}
	if maps.Equal(currentSet, desiredSet) {
		return false, nil
	}
	if err := c.p.Writer.SetBackends(wtxn, serviceName, source.Kubernetes, desired...); err != nil {
		return false, err
	}
	return true, nil
}

func (c *cclrpController) removePseudoFrontends(wtxn writer.WriteTxn, serviceName lb.ServiceName) {
	for frontend := range c.p.Writer.Frontends().List(wtxn, lb.FrontendByServiceName(serviceName)) {
		c.p.Writer.DeleteFrontend(wtxn, frontend.Address)
	}
}

func (c *cclrpController) cleanupPolicy(wtxn writer.WriteTxn, state *ClusterwideLocalRedirectPolicyState) error {
	cleaned := map[string]struct{}{}
	for _, mapping := range state.Mappings {
		key := cclrpPortKey(mapping.Port, mapping.Protocol)
		if _, found := cleaned[key]; found {
			continue
		}
		cleaned[key] = struct{}{}
		if err := c.cleanupMapping(wtxn, cclrpMappingServiceName(state.Name, clusterwideLocalRedirectPort{
			Port:     mapping.Port,
			Protocol: mapping.Protocol,
		})); err != nil {
			return err
		}
	}
	return nil
}

func (c *cclrpController) cleanupMapping(wtxn writer.WriteTxn, serviceName lb.ServiceName) error {
	c.clearRedirects(wtxn, serviceName)
	if err := c.p.Writer.DeleteBackendsOfService(wtxn, serviceName, source.Kubernetes); err != nil {
		return err
	}
	if _, err := c.p.Writer.DeleteServiceAndFrontends(wtxn, serviceName); err != nil && !errors.Is(err, statedb.ErrObjectNotFound) {
		return err
	}
	return nil
}

func (c *cclrpController) clearRedirects(wtxn writer.WriteTxn, serviceName lb.ServiceName) {
	for frontend := range c.p.Writer.Frontends().All(wtxn) {
		if frontend.RedirectTo != nil && frontend.RedirectTo.Equal(serviceName) {
			c.p.Writer.SetRedirectTo(wtxn, frontend, nil)
		}
	}
}

func (c *cclrpController) insertState(wtxn writer.WriteTxn, state *ClusterwideLocalRedirectPolicyState) {
	current, _, found := c.p.States.Get(wtxn, cclrpStateNameIndex.Query(state.Name))
	if found && reflect.DeepEqual(current, state) {
		return
	}
	if _, _, err := c.p.States.Insert(wtxn, state); err != nil {
		c.p.Log.Error("Failed to update compiled CCLRP state", logfields.Name, state.Name, logfields.Error, err)
	}
}

func cclrpMappingServiceName(policyName string, port clusterwideLocalRedirectPort) lb.ServiceName {
	key := fmt.Sprintf("%s\x00%d\x00%s", policyName, port.Port, port.Protocol)
	sum := sha256.Sum256([]byte(key))
	return lb.NewServiceName("cilium", "cclrp-"+hex.EncodeToString(sum[:8]))
}

func cclrpPortKey(port uint16, protocol lb.L4Type) string {
	return fmt.Sprintf("%d/%s", port, protocol)
}

func appendError(existing, next string) string {
	if existing == "" {
		return next
	}
	if strings.Contains(existing, next) {
		return existing
	}
	return existing + "; " + next
}

func addPendingInitializer(watches *statedb.WatchSet, initialized bool, watch <-chan struct{}) {
	if !initialized {
		watches.Add(watch)
	}
}
