// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/cilium/hive"
	"github.com/cilium/hive/script"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/api/v1/models"
)

// newClusterwideLRPListCommand provides the "lrp/clusterwide-list" script command.
func newClusterwideLRPListCommand(
	db *statedb.DB,
	states statedb.Table[*ClusterwideLocalRedirectPolicyState],
) hive.ScriptCmdsOut {
	return hive.NewScriptCmds(map[string]script.Cmd{
		"lrp/clusterwide-list": script.Command(
			script.CmdUsage{
				Summary: "Write the compiled ClusterwideLRP state ('cilium lrp clusterwide list')",
				Args:    "[output file]",
				Detail: []string{
					"Writes a table of compiled per-node ClusterwideLRP state to stdout or a file.",
					"The table includes policy, matcher, backend namespace, port mapping, frontend, and backends.",
					"Backend entries continue on indented rows. Empty frontend or backend lists are shown explicitly.",
					"Format is not guaranteed to be stable as this command is for debugging purposes.",
				},
			},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				return func(s *script.State) (stdout string, stderr string, err error) {
					clusterwideLRPStates := getClusterwideLRPStates(db.ReadTxn(), states)
					sort.Slice(clusterwideLRPStates, func(i, j int) bool {
						return valueOrEmpty(clusterwideLRPStates[i].Name) < valueOrEmpty(clusterwideLRPStates[j].Name)
					})
					data := formatClusterwideLRPStates(clusterwideLRPStates) + "\n"

					if len(args) == 1 {
						err = os.WriteFile(s.Path(args[0]), []byte(data), 0644)
					} else {
						stdout = data
					}
					return
				}, nil
			},
		),
	})
}

func formatClusterwideLRPStates(states []*models.ClusterwideLRPState) string {
	var output bytes.Buffer
	tw := tabwriter.NewWriter(&output, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "Policy\tMatcher\tBackend Namespace\tPort Mapping\tFrontend\tBackends\tError")
	for _, state := range states {
		if state == nil {
			continue
		}
		writeClusterwideLRPState(tw, state)
	}
	_ = tw.Flush()
	lines := strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	return strings.Join(lines, "\n")
}

func writeClusterwideLRPState(tw *tabwriter.Writer, state *models.ClusterwideLRPState) {
	name := valueOrEmpty(state.Name)
	matcher := valueOrEmpty(state.Matcher)
	backendNamespace := valueOrEmpty(state.BackendNamespace)
	firstPolicyRow := true
	for _, mapping := range state.Mappings {
		if mapping == nil {
			continue
		}
		protocol := valueOrEmpty(mapping.Protocol)
		ports := fmt.Sprintf("%d/%s -> %d/%s", int32Value(mapping.Port), protocol, int32Value(mapping.TargetPort), protocol)
		frontendsByFamily := map[string][]*models.ClusterwideLRPAddress{}
		for _, frontend := range mapping.Frontends {
			if frontend != nil {
				family := clusterwideLRPAddressFamily(frontend)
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
				family = clusterwideLRPAddressFamily(mapping.Backends[0])
			}
			writeClusterwideLRPMapping(tw, state, &firstPolicyRow, name, matcher, backendNamespace, ports,
				"(no frontends, "+family+")", mapping.Backends, mapping.Error)
			continue
		}
		for _, family := range families {
			backends := make([]*models.ClusterwideLRPAddress, 0, len(mapping.Backends))
			for _, backend := range mapping.Backends {
				if backend != nil && clusterwideLRPAddressFamily(backend) == family {
					backends = append(backends, backend)
				}
			}
			writeClusterwideLRPMapping(tw, state, &firstPolicyRow, name, matcher, backendNamespace, ports,
				strings.Join(clusterwideLRPAddresses(frontendsByFamily[family]), ", "), backends, mapping.Error)
		}
	}
	if firstPolicyRow {
		fmt.Fprintf(tw, "%s\t%s\t%s\t-\t(no mappings)\t(no backends)\t%s\n",
			name, matcher, backendNamespace, state.Error)
	}
}

func writeClusterwideLRPMapping(
	tw *tabwriter.Writer,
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
	backendAddresses := clusterwideLRPAddresses(backends)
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
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			policyCell, matcherCell, namespaceCell, portsCell, frontendCell, backendCell, errorCell)
	}
}

func clusterwideLRPAddressFamily(address *models.ClusterwideLRPAddress) string {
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

func clusterwideLRPAddresses(addresses []*models.ClusterwideLRPAddress) []string {
	result := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if address == nil {
			continue
		}
		result = append(result, fmt.Sprintf("%s/%s",
			net.JoinHostPort(valueOrEmpty(address.IP), strconv.Itoa(int(int32Value(address.Port)))),
			valueOrEmpty(address.Protocol)))
	}
	sort.Strings(result)
	return result
}

func valueOrEmpty[T ~string](value *T) string {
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
