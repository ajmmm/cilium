<!-- This file was not reviewed by a human before submission -->

# CCLRP PoC assumptions

This document records assumptions for the second CiliumClusterwideLocalRedirectPolicy (CCLRP) prototype. They are working constraints for the PoC, not resolutions of the CFP's open questions or a claim that the CFP is ready for review.

## API and datapath assumptions

1. **Backend namespace is explicit.** A policy must identify the namespace from which backend pods are selected. The PoC will not rely on a namespace label in a cluster-wide pod selector to provide this boundary.
2. **Port mappings are explicit.** Each redirect must specify the frontend port, backend target port, and protocol. The PoC will not inherit all-port behavior or infer mappings from port names or Pod container-port declarations.
3. **One address per `addressMatcher`.** A matcher identifies one IP address. Policies that need both IPv4 and IPv6 use separate address matchers.
4. **Skip-map matching is protocol-aware.** The PoC distinguishes transport protocols when matching redirect frontends. The existing protocol-neutral skip-map behavior is treated as a legacy implementation detail, not a constraint for CCLRP.

## Status assumptions for the PoC

5. **API admission determines acceptance.** The PoC does not add an operator-owned `Accepted` condition that repeats successful Kubernetes admission. Invalid object shape and schema-expressible constraints are rejected by the API server.
6. **Reconciliation errors are node-local.** Agents retain local failures in their state and expose them through per-node diagnostics. The PoC does not have agents write node entries into shared CCLRP status; no cluster-wide reporting channel has been designed.
7. **No cluster-wide `Ready` condition.** The absence of a reported local error does not prove that every node has reconciled the current generation. If cluster-wide error reporting is pursued, its source, aggregation, stale-generation handling, and scale behavior need a separate design.

These status assumptions guide the prototype and do not settle the CFP's status contract. The CFP's open questions remain unchanged until discussed with peers.
