// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package benchmark

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/pkg/k8s"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_discovery_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/discovery/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	k8sTestUtils "github.com/cilium/cilium/pkg/k8s/testutils"
	"github.com/cilium/cilium/pkg/loadbalancer"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	policyapi "github.com/cilium/cilium/pkg/policy/api"
)

var (
	//go:embed testdata/service.yaml
	serviceYaml []byte

	//go:embed testdata/endpointslice.yaml
	endpointSliceYaml []byte
)

type benchmarkObjectSet struct {
	services         []*slim_corev1.Service
	endpointSlices   []*k8s.Endpoints
	pods             []*slim_corev1.Pod
	lrps             []*ciliumv2.CiliumLocalRedirectPolicy
	cclrps           []*ciliumv2alpha1.CiliumClusterwideLocalRedirectPolicy
	comparable       bool
	backendCount     int
	lrpBackendCounts map[loadbalancer.ServiceName]int
	lrpBackendIPs    map[loadbalancer.ServiceName]map[netip.Addr]struct{}
	lrpBackendLastIP map[loadbalancer.ServiceName]netip.Addr
	lrpServices      map[loadbalancer.ServiceName]loadbalancer.ServiceName
	lrpTargets       map[loadbalancer.ServiceName]loadbalancer.ServiceName
}

func generateBenchmarkObjects(logger *slog.Logger, cfg Config) *benchmarkObjectSet {
	policyCount, backendPods, unmatchedPods, sharedNamespace := cfg.ServiceMatcherLRPs, cfg.LRPBackends, cfg.UnmatchedLRPNamespacePods, cfg.ServiceMatcherLRPSharedNamespace
	clusterwide := cfg.ClusterwideServiceMatcherLRPs > 0
	if clusterwide {
		policyCount, backendPods, unmatchedPods, sharedNamespace = cfg.ClusterwideServiceMatcherLRPs, cfg.ClusterwideLRPBackends, cfg.ClusterwideUnmatchedPods, cfg.ClusterwideSharedNamespace
	}
	comparable := clusterwide || cfg.LRPComparable
	objects := &benchmarkObjectSet{
		comparable:     comparable,
		services:       make([]*slim_corev1.Service, 0, cfg.Services),
		endpointSlices: make([]*k8s.Endpoints, 0, cfg.Services),
	}
	if policyCount > 0 {
		unmatchedNamespaces := policyCount
		if sharedNamespace {
			unmatchedNamespaces = 1
		}
		podCapacity := policyCount*backendPods + unmatchedNamespaces*unmatchedPods
		objects.pods = make([]*slim_corev1.Pod, 0, podCapacity)
		objects.lrps = make([]*ciliumv2.CiliumLocalRedirectPolicy, 0, policyCount)
		objects.cclrps = make([]*ciliumv2alpha1.CiliumClusterwideLocalRedirectPolicy, 0, policyCount)
		objects.lrpBackendCounts = make(map[loadbalancer.ServiceName]int, policyCount)
		objects.lrpBackendIPs = make(map[loadbalancer.ServiceName]map[netip.Addr]struct{}, policyCount)
		objects.lrpBackendLastIP = make(map[loadbalancer.ServiceName]netip.Addr, policyCount)
		objects.lrpServices = make(map[loadbalancer.ServiceName]loadbalancer.ServiceName, policyCount)
		objects.lrpTargets = make(map[loadbalancer.ServiceName]loadbalancer.ServiceName, policyCount)
	}

	obj, err := k8sTestUtils.DecodeObject(serviceYaml)
	if err != nil {
		panic(err)
	}
	svc := obj.(*slim_corev1.Service)

	svcAddr, err := netip.ParseAddr(svc.Spec.ClusterIP)
	if err != nil {
		panic(err)
	}

	obj, err = k8sTestUtils.DecodeObject(endpointSliceYaml)
	if err != nil {
		panic(err)
	}
	slice := obj.(*slim_discovery_v1.EndpointSlice)

	sliceAddr, err := netip.ParseAddr(slice.Endpoints[0].Addresses[0])
	if err != nil {
		panic(err)
	}

	for serviceIndex := range cfg.Services {
		tmpSvc := svc.DeepCopy()
		tmpSvcIPString := offsetIPv4(svcAddr, serviceIndex).String()
		tmpSvc.Spec.ClusterIP = tmpSvcIPString
		tmpSvc.Spec.ClusterIPs = []string{tmpSvcIPString}

		tmpSvc.Name = fmt.Sprintf("%s-%06d", svc.Name, serviceIndex)
		if serviceIndex < policyCount && !sharedNamespace {
			// Keep each target service and its LRP backends in a separate namespace.
			// LRP scans every pod in its namespace before applying the endpoint
			// selector, so distinct namespaces isolate each policy's scan.
			tmpSvc.Namespace = fmt.Sprintf("%s-%06d", svc.Namespace, serviceIndex)
		}

		tmpSvc.Spec.Selector = maps.Clone(svc.Spec.Selector)
		selectorValue := fmt.Sprintf("%s-%06d", svc.Spec.Selector["name"], serviceIndex)
		tmpSvc.Spec.Selector["name"] = selectorValue
		if serviceIndex < policyCount {
			// The embedded Service exposes HTTP, so rewrite its single port as DNS.
			// In the original LRP workload only the final pod exposes dns-tcp,
			// forcing a full named-port scan.
			tmpSvc.Spec.Ports[0].Name = "dns-tcp"
			tmpSvc.Spec.Ports[0].Port = 53
		}

		tmpSlice := slice.DeepCopy()
		tmpSlice.Namespace = tmpSvc.Namespace
		tmpSlice.Name = fmt.Sprintf("%s-%06d", slice.Name, serviceIndex)
		tmpSlice.Labels = maps.Clone(slice.Labels)
		tmpSlice.Labels["kubernetes.io/service-name"] = tmpSvc.Name
		tmpSlice.Endpoints = make([]slim_discovery_v1.Endpoint, 0, cfg.EndpointsPerService)
		if serviceIndex < policyCount {
			// Kubernetes normally derives the EndpointSlice ports for the Service.
			// The benchmark creates both independently, so mirror the rewritten
			// Service port here.
			portName := "dns-tcp"
			port := int32(53)
			tmpSlice.Ports[0].Name = &portName
			tmpSlice.Ports[0].Port = &port
		}

		for podIndex := range cfg.EndpointsPerService {
			backendIndex := serviceIndex*cfg.EndpointsPerService + podIndex
			podIP := offsetIPv4(sliceAddr, backendIndex).String()

			endpoint := slice.Endpoints[0]
			endpoint.Addresses = []string{podIP}
			tmpSlice.Endpoints = append(tmpSlice.Endpoints, endpoint)
		}

		objects.services = append(objects.services, tmpSvc)
		parsedEndpoints := k8s.ParseEndpointSliceV1(logger, tmpSlice)
		objects.endpointSlices = append(objects.endpointSlices, parsedEndpoints)
		objects.backendCount += countEndpointBackends(parsedEndpoints)
		if serviceIndex < policyCount {
			targetService := loadbalancer.NewServiceName(tmpSvc.Namespace, tmpSvc.Name)
			var lrpService loadbalancer.ServiceName
			if clusterwide {
				policy := newClusterwideServiceMatcher(tmpSvc.Namespace, tmpSvc.Name, selectorValue, serviceIndex)
				objects.cclrps = append(objects.cclrps, policy)
				lrpService = clusterwideRedirectServiceName(policy.Name)
			} else {
				lrp := newServiceMatcherLRP(tmpSvc.Namespace, tmpSvc.Name, selectorValue, serviceIndex, comparable)
				objects.lrps = append(objects.lrps, lrp)
				lrpService = localRedirectServiceName(lrp.Namespace, lrp.Name)
			}
			backendIPs := make(map[netip.Addr]struct{}, backendPods)
			backendCount := 0
			for podIndex := range backendPods {
				backendIndex := cfg.Services*cfg.EndpointsPerService + serviceIndex*backendPods + podIndex
				podIP := offsetIPv4(sliceAddr, backendIndex)
				pod := newPod(tmpSvc.Namespace, selectorValue, serviceIndex, podIndex, backendPods, podIP.String(), nodeTypes.GetName(), comparable)
				objects.pods = append(objects.pods, pod)
				backendIPs[podIP] = struct{}{}
				count := countPodBackends(pod)
				if comparable {
					count = 1
				}
				backendCount += count
				objects.backendCount += count
			}
			objects.lrpBackendCounts[lrpService] = backendCount
			objects.lrpBackendIPs[lrpService] = backendIPs
			objects.lrpBackendLastIP[lrpService] = offsetIPv4(sliceAddr, cfg.Services*cfg.EndpointsPerService+(serviceIndex+1)*backendPods-1)
			objects.lrpServices[targetService] = lrpService
			objects.lrpTargets[lrpService] = targetService
		}
	}

	if policyCount > 0 && unmatchedPods > 0 {
		unmatchedNamespaces := policyCount
		if sharedNamespace {
			unmatchedNamespaces = 1
		}
		for namespaceIndex := range unmatchedNamespaces {
			namespace := svc.Namespace
			if !sharedNamespace {
				namespace = fmt.Sprintf("%s-%06d", svc.Namespace, namespaceIndex)
			}
			for podIndex := range unmatchedPods {
				podIndexInSet := namespaceIndex*unmatchedPods + podIndex
				backendIndex := cfg.Services*cfg.EndpointsPerService + policyCount*backendPods + podIndexInSet
				podIP := offsetIPv4(sliceAddr, backendIndex).String()
				pod := newPod(namespace, "unmatched", cfg.Services+namespaceIndex, podIndex, unmatchedPods, podIP, nodeTypes.GetName(), comparable)
				pod.Name = fmt.Sprintf("unmatched-%06d-%06d", namespaceIndex, podIndex)
				objects.pods = append(objects.pods, pod)
			}
		}
	}
	return objects
}

func countEndpointBackends(endpoints *k8s.Endpoints) int {
	count := 0
	for _, backend := range endpoints.Backends {
		count += len(backend.Ports)
	}
	return count
}

func countPodBackends(pod *slim_corev1.Pod) int {
	count := 0
	for _, container := range pod.Spec.Containers {
		count += len(container.Ports)
	}
	return count
}

func offsetIPv4(base netip.Addr, offset int) netip.Addr {
	addr := base.As4()
	value := uint64(addr[0])<<24 | uint64(addr[1])<<16 | uint64(addr[2])<<8 | uint64(addr[3])
	value += uint64(offset)
	if value > uint64(^uint32(0)) {
		panic("benchmark IPv4 address range exhausted")
	}
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

func newPod(namespace, selectorValue string, serviceIndex, podIndex, podsPerLRP int, podIP, nodeName string, comparable bool) *slim_corev1.Pod {
	ports := []slim_corev1.ContainerPort{{
		Name:          "dns",
		ContainerPort: 53,
		Protocol:      slim_corev1.ProtocolUDP,
	}}
	if comparable || podIndex == podsPerLRP-1 {
		// In the original workload only the final pod has this port. Comparable
		// workloads include it on every backend for both policy types.
		ports = append(ports, slim_corev1.ContainerPort{
			Name:          "dns-tcp",
			ContainerPort: 53,
			Protocol:      slim_corev1.ProtocolTCP,
		})
	}

	return &slim_corev1.Pod{
		ObjectMeta: slim_metav1.ObjectMeta{
			Name:      fmt.Sprintf("backend-%06d-%06d", serviceIndex, podIndex),
			Namespace: namespace,
			Labels: map[string]string{
				"name": selectorValue,
			},
		},
		Spec: slim_corev1.PodSpec{
			NodeName: nodeName,
			Containers: []slim_corev1.Container{{
				Name:  "backend",
				Ports: ports,
			}},
		},
		Status: slim_corev1.PodStatus{
			Phase:  slim_corev1.PodRunning,
			PodIP:  podIP,
			PodIPs: []slim_corev1.PodIP{{IP: podIP}},
			Conditions: []slim_corev1.PodCondition{{
				Type:   slim_corev1.PodReady,
				Status: slim_corev1.ConditionTrue,
			}},
		},
	}
}

func newServiceMatcherLRP(namespace, serviceName, selectorValue string, serviceIndex int, comparable bool) *ciliumv2.CiliumLocalRedirectPolicy {
	ports := []ciliumv2.PortInfo{{Name: "dns", Port: "53", Protocol: policyapi.ProtoUDP}, {Name: "dns-tcp", Port: "53", Protocol: policyapi.ProtoTCP}}
	if comparable {
		ports = ports[1:]
	}
	return &ciliumv2.CiliumLocalRedirectPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-%06d", benchmarkLRPName, serviceIndex),
			Namespace: namespace,
		},
		Spec: ciliumv2.CiliumLocalRedirectPolicySpec{
			SkipRedirectFromBackend: comparable,
			RedirectFrontend: ciliumv2.RedirectFrontend{
				ServiceMatcher: &ciliumv2.ServiceInfo{
					Name:      serviceName,
					Namespace: namespace,
				},
			},
			RedirectBackend: ciliumv2.RedirectBackend{
				LocalEndpointSelector: slim_metav1.LabelSelector{
					MatchLabels: map[string]string{"name": selectorValue},
				},
				ToPorts: ports,
			},
		},
	}
}

const benchmarkLRPName = "benchmark-lrp"

func localRedirectServiceName(namespace, lrpName string) loadbalancer.ServiceName {
	return loadbalancer.NewServiceName(namespace, lrpName+":local-redirect")
}

func newClusterwideServiceMatcher(namespace, serviceName, selectorValue string, serviceIndex int) *ciliumv2alpha1.CiliumClusterwideLocalRedirectPolicy {
	return &ciliumv2alpha1.CiliumClusterwideLocalRedirectPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("benchmark-cclrp-%06d", serviceIndex)},
		Spec: ciliumv2alpha1.CiliumClusterwideLocalRedirectPolicySpec{
			ServiceMatcher:        &ciliumv2alpha1.CiliumClusterwideLocalRedirectPolicyServiceMatcher{Namespace: namespace, ServiceName: serviceName},
			BackendNamespace:      namespace,
			LocalEndpointSelector: slim_metav1.LabelSelector{MatchLabels: map[string]string{"name": selectorValue}},
			Ports:                 []ciliumv2alpha1.CiliumClusterwideLocalRedirectPolicyPort{{Port: 53, TargetPort: 53, Protocol: policyapi.ProtoTCP}},
		},
	}
}

func clusterwideRedirectServiceName(policyName string) loadbalancer.ServiceName {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%s", policyName, 53, loadbalancer.TCP)))
	return loadbalancer.NewServiceName("cilium", "cclrp-"+hex.EncodeToString(sum[:8]))
}
