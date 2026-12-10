// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/command"
)

var lrpClusterwideCmd = &cobra.Command{
	Use:   "clusterwide",
	Short: "Manage clusterwide local redirect policies",
}

var lrpClusterwideListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List compiled clusterwide local redirect policy state",
	Run: func(cmd *cobra.Command, args []string) {
		listClusterwideLRPs(cmd)
	},
}

func init() {
	LRPCmd.AddCommand(lrpClusterwideCmd)
	lrpClusterwideCmd.AddCommand(lrpClusterwideListCmd)
	command.AddOutputOption(lrpClusterwideListCmd)
}

func listClusterwideLRPs(cmd *cobra.Command) {
	list, err := client.GetClusterwideLRPStates()
	if err != nil {
		Fatalf("Cannot get clusterwide lrp list: %s", err)
	}

	if command.OutputOption() {
		if err := command.PrintOutput(list); err != nil {
			os.Exit(1)
		}
		return
	}

	printClusterwideLRPList(cmd.OutOrStdout(), list)
}

func printClusterwideLRPList(out io.Writer, list []*models.ClusterwideLRPState) {
	sort.Slice(list, func(i, j int) bool {
		if list[i] == nil {
			return list[j] != nil
		}
		if list[j] == nil {
			return false
		}
		return stringValue(list[i].Name) < stringValue(list[j].Name)
	})

	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "Policy\tMatcher\tBackend Namespace\tPort Mapping\tFrontend\tBackends\tError")
	for _, state := range list {
		if state != nil {
			writeClusterwideLRPState(w, state)
		}
	}
	_ = w.Flush()
}

func writeClusterwideLRPState(w *tabwriter.Writer, state *models.ClusterwideLRPState) {
	name := stringValue(state.Name)
	matcher := stringValue(state.Matcher)
	backendNamespace := stringValue(state.BackendNamespace)
	firstPolicyRow := true
	for _, mapping := range state.Mappings {
		if mapping == nil {
			continue
		}
		protocol := stringValue(mapping.Protocol)
		ports := fmt.Sprintf("%d/%s -> %d/%s", int32Value(mapping.Port), protocol, int32Value(mapping.TargetPort), protocol)
		frontendsByFamily := map[string][]*models.ClusterwideLRPAddress{}
		for _, frontend := range mapping.Frontends {
			if frontend != nil {
				family := clusterwideLRPFamily(frontend)
				frontendsByFamily[family] = append(frontendsByFamily[family], frontend)
			}
		}
		families := make([]string, 0, len(frontendsByFamily))
		for family := range frontendsByFamily {
			families = append(families, family)
		}
		sort.Strings(families)
		if len(families) == 0 {
			family := "unknown-family"
			if len(mapping.Backends) > 0 {
				family = clusterwideLRPFamily(mapping.Backends[0])
			}
			writeClusterwideLRPMapping(w, state, &firstPolicyRow, name, matcher, backendNamespace, ports,
				"(no frontends, "+family+")", mapping.Backends, mapping.Error)
			continue
		}
		for _, family := range families {
			backends := make([]*models.ClusterwideLRPAddress, 0, len(mapping.Backends))
			for _, backend := range mapping.Backends {
				if backend != nil && clusterwideLRPFamily(backend) == family {
					backends = append(backends, backend)
				}
			}
			writeClusterwideLRPMapping(w, state, &firstPolicyRow, name, matcher, backendNamespace, ports,
				joinClusterwideLRPAddresses(frontendsByFamily[family]), backends, mapping.Error)
		}
	}
	if firstPolicyRow {
		fmt.Fprintf(w, "%s\t%s\t%s\t-\t(no mappings)\t(no backends)\t%s\n",
			name, matcher, backendNamespace, state.Error)
	}
}

func writeClusterwideLRPMapping(
	w *tabwriter.Writer,
	state *models.ClusterwideLRPState,
	firstPolicyRow *bool,
	name, matcher, backendNamespace, ports, frontend string,
	backends []*models.ClusterwideLRPAddress,
	mappingError string,
) {
	errorText := mappingError
	if errorText == "" && *firstPolicyRow {
		errorText = state.Error
	}
	backendAddresses := clusterwideLRPAddressStrings(backends)
	if len(backendAddresses) == 0 {
		backendAddresses = []string{"(no backends)"}
	}
	for i, backend := range backendAddresses {
		policyCell, matcherCell, namespaceCell, portsCell, frontendCell, errorCell := "", "", "", "", "", ""
		if i == 0 {
			if *firstPolicyRow {
				policyCell, matcherCell, namespaceCell = name, matcher, backendNamespace
				*firstPolicyRow = false
			}
			portsCell, frontendCell, errorCell = ports, frontend, errorText
		}
		backendCell := fmt.Sprintf("%d => %s", i+1, backend)
		if len(backends) == 0 {
			backendCell = backend
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			policyCell, matcherCell, namespaceCell, portsCell, frontendCell, backendCell, errorCell)
	}
}

func clusterwideLRPFamily(address *models.ClusterwideLRPAddress) string {
	if address == nil || address.IP == nil {
		return "unknown-family"
	}
	ip, err := netip.ParseAddr(*address.IP)
	if err != nil {
		return "unknown-family"
	}
	if ip.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

func joinClusterwideLRPAddresses(addresses []*models.ClusterwideLRPAddress) string {
	return strings.Join(clusterwideLRPAddressStrings(addresses), ", ")
}

func clusterwideLRPAddressStrings(addresses []*models.ClusterwideLRPAddress) []string {
	result := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if address == nil {
			continue
		}
		result = append(result, fmt.Sprintf("%s/%s",
			net.JoinHostPort(stringValue(address.IP), strconv.Itoa(int(int32Value(address.Port)))),
			stringValue(address.Protocol)))
	}
	sort.Strings(result)
	return result
}

func stringValue[T ~string](value *T) string {
	if value == nil {
		return ""
	}
	return string(*value)
}

func int32Value(value *int32) int32 {
	if value == nil {
		return 0
	}
	return *value
}
