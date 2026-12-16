/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* This file was not reviewed by a human before submission */
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"
#include "scapy.h"

/* Enable CT debug output */
#undef QUIET_CT

/* Define an endpoint ID that we'll use as index into policy maps. */
#define TEST_LXC_ID_LOCAL_V4 234
#define TEST_LXC_ID_LOCAL_V6 235

/* Define mac addresses we expect to see on redirected packet */
static volatile const __u8 *node_mac = mac_three;
static volatile const __u8 *ep_mac = mac_four;

/* Counters for mock helper calls and cil_to_container() entries. */
enum {
	RECORD_TAILCALL = 0,
	RECORD_REDIRECT,
	RECORD_REDIRECT_PEER,
	RECORD_CIL_TO_CONTAINER,
	RECORD__MAX
};

static unsigned int num_calls[RECORD__MAX] = {};
static int redirect_ifindex;
static int redirect_peer_ifindex;
static __u32 redirect_mark;
static __u32 redirect_peer_mark;

static __always_inline
void clear_records(void)
{
	/* Reset counters in case a previous scenario ran in the same .o */
	num_calls[RECORD_TAILCALL] = 0;
	num_calls[RECORD_REDIRECT] = 0;
	num_calls[RECORD_REDIRECT_PEER] = 0;
	num_calls[RECORD_CIL_TO_CONTAINER] = 0;
	redirect_ifindex = 0;
	redirect_mark = 0;
	redirect_peer_ifindex = 0;
	redirect_peer_mark = 0;
}

/* TEST_MOCK_REDIRECT_TO_CIL_TO_CONTAINER controls behaviour of mocked redirect():
 *  - If defined: perform a synthetic tailcall into cil_to_container() to trigger
 *    the expected journey of a packet, which results in a status of CTX_ACT_OK
 *    to deliver a packet.
 *  - Otherwise: return CTX_ACT_REDIRECT like bpf_redirect().
 *
 * With endpoint routes, we mock the redirect into cil_to_container() for both
 * legacy host routing and netkit. This replicates the packet journey through
 * the host-facing veth/netkit device.
 */
#if (!defined(__CONFIG_ENABLE_BPF_HOST_ROUTING) || defined(__CONFIG_ENABLE_NETKIT)) \
	&& defined(__CONFIG_ENABLE_ENDPOINT_ROUTES)
#define TEST_MOCK_REDIRECT_TO_CIL_TO_CONTAINER
#define TEST_EXPECTED_REDIRECT_STATUS CTX_ACT_OK
#else
#undef TEST_MOCK_REDIRECT_TO_CIL_TO_CONTAINER
#define TEST_EXPECTED_REDIRECT_STATUS CTX_ACT_REDIRECT
#endif

#ifdef TEST_MOCK_REDIRECT_TO_CIL_TO_CONTAINER
static __always_inline int pod_receive_packet(struct __ctx_buff *ctx);
#endif

/* Mocked out BPF helpers that we're intending to test usage of. */
int mock_ctx_redirect(const struct __ctx_buff *ctx,
		      int ifindex,
		      __u32 flags __maybe_unused)
{
	num_calls[RECORD_REDIRECT]++;
	redirect_ifindex = ifindex;
	redirect_mark = ctx->mark;
#ifdef TEST_MOCK_REDIRECT_TO_CIL_TO_CONTAINER
	num_calls[RECORD_CIL_TO_CONTAINER]++;
	return pod_receive_packet((struct __ctx_buff *)ctx);
#else
	return CTX_ACT_REDIRECT;
#endif
}

int mock_ctx_redirect_peer(const struct __ctx_buff *ctx __maybe_unused,
			   int ifindex,
			   __u32 flags __maybe_unused)
{
	num_calls[RECORD_REDIRECT_PEER]++;
	redirect_peer_ifindex = ifindex;
	redirect_peer_mark = ctx->mark;
	return CTX_ACT_REDIRECT;
}

static inline int tail_ipv4_ct_ingress_policy_only(struct __ctx_buff *ctx);

__section_entry
int mock_handle_policy4(struct __ctx_buff *ctx)
{
	num_calls[RECORD_TAILCALL]++;

	/* If we've invoked a policy tailcall exactly once, we can proceed to
	 * a redirect. In the case of bpf_lxc, we need to call the subsequent
	 * policy function manually to get to the final redirect_ep() call.
	 */
	if (num_calls[RECORD_TAILCALL] == 1)
		return tail_ipv4_ct_ingress_policy_only(ctx);

	return CTX_ACT_DROP;
}

static inline int tail_ipv6_ct_ingress_policy_only(struct __ctx_buff *ctx);

__section_entry
int mock_handle_policy6(struct __ctx_buff *ctx)
{
	num_calls[RECORD_TAILCALL]++;

	/* If we've invoked a policy tailcall exactly once, we can proceed to
	 * a redirect. In the case of bpf_lxc, we need to call the subsequent
	 * policy function manually to get to the final redirect_ep() call.
	 */
	if (num_calls[RECORD_TAILCALL] == 1)
		return tail_ipv6_ct_ingress_policy_only(ctx);

	return CTX_ACT_DROP;
}

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, 256);
	__array(values, int());
} mock_policy_call_map __section(".maps") = {
	.values = {
		[TEST_LXC_ID_LOCAL_V4] = &mock_handle_policy4,
		[TEST_LXC_ID_LOCAL_V6] = &mock_handle_policy6,
	},
};

static __always_inline __maybe_unused void
mock_tail_call_dynamic(struct __ctx_buff *ctx __maybe_unused,
		       const void *map __maybe_unused,
		       __u32 slot __maybe_unused)
{
	tail_call(ctx, &mock_policy_call_map, slot);
}

#define tail_call_dynamic mock_tail_call_dynamic
#define ctx_redirect mock_ctx_redirect
#define ctx_redirect_peer mock_ctx_redirect_peer

/* Load the appropriate BPF programs. */
#include "lib/bpf_lxc.h"

/* Assign necessary load-time configs */
ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(union v4addr, endpoint_ipv4, { .be32 = v4_pod_one })
ASSIGN_CONFIG(union v6addr, endpoint_ipv6, { .addr = v6_pod_one_addr })

#define TEST_ENDPOINT_IFINDEX 25
#define TEST_CLIENT_ENDPOINT_IFINDEX 26
ASSIGN_CONFIG(__u32, interface_ifindex, TEST_ENDPOINT_IFINDEX)

/* Deal with all configuration permutations that affect the operation of
 * the local_delivery code paths:
 *
 * - Datapath driver
 * - BPF host routing
 * - Per-endpoint routes
 */
#ifdef __CONFIG_ENABLE_NETKIT
#define TEST_DRIVER_NAME "netkit"
ASSIGN_CONFIG(bool, enable_netkit, true)
#else
#define TEST_DRIVER_NAME "veth"
ASSIGN_CONFIG(bool, enable_netkit, false)
#endif
#ifdef __CONFIG_ENABLE_BPF_HOST_ROUTING
#define TEST_ROUTING_NAME "+bpf"
ASSIGN_CONFIG(bool, enable_bpf_host_routing, true)
#else
#define TEST_ROUTING_NAME "+legacy"
ASSIGN_CONFIG(bool, enable_bpf_host_routing, false)
#endif
#ifdef __CONFIG_ENABLE_ENDPOINT_ROUTES
#define TEST_EPROUTES_NAME "+epr"
ASSIGN_CONFIG(bool, enable_endpoint_routes, true)
#else
#define TEST_EPROUTES_NAME ""
ASSIGN_CONFIG(bool, enable_endpoint_routes, false)
#endif

#define TEST_CONFIG_NAME TEST_DRIVER_NAME TEST_ROUTING_NAME TEST_EPROUTES_NAME

/* Legacy endpoint-route delivery redirects using the destination endpoint's
 * map entry. Policy-tailcall paths use the interface index configured for the
 * mocked destination endpoint.
 */
#if !defined(__CONFIG_ENABLE_BPF_HOST_ROUTING) && defined(__CONFIG_ENABLE_ENDPOINT_ROUTES)
#define TEST_EXPECTED_SYNACK_REDIRECT_IFINDEX TEST_CLIENT_ENDPOINT_IFINDEX
#else
#define TEST_EXPECTED_SYNACK_REDIRECT_IFINDEX TEST_ENDPOINT_IFINDEX
#endif

/* TEST_EXPECTED_MARK_VALUE defines what skb mark we should expect to see.
 *
 * With netkit and endpoint routes, local delivery marks packets whose ingress
 * policy was already checked before redirecting. cil_to_container() uses the
 * mark to skip the duplicate check. Legacy routing with endpoint routes still
 * uses the identity mark for its direct redirect path.
 */
#if defined(__CONFIG_ENABLE_NETKIT) && defined(__CONFIG_ENABLE_ENDPOINT_ROUTES)
#define TEST_EXPECTED_MARK_VALUE MARK_MAGIC_INGRESS_DONE
#elif !defined(__CONFIG_ENABLE_BPF_HOST_ROUTING) && defined(__CONFIG_ENABLE_ENDPOINT_ROUTES)
#define TEST_EXPECTED_MARK_VALUE MARK_MAGIC_IDENTITY
#else
#define TEST_EXPECTED_MARK_VALUE 0
#endif

/* Expected helper calls for packets redirected to a local endpoint. */
#ifdef __CONFIG_ENABLE_NETKIT
#ifdef __CONFIG_ENABLE_ENDPOINT_ROUTES
#define TEST_EXPECTED_NUM_CALLS { 1, 1, 0, 1 }
#else
#define TEST_EXPECTED_NUM_CALLS { 1, 1, 0, 0 }
#endif
#else /* !netkit */
#ifdef __CONFIG_ENABLE_BPF_HOST_ROUTING
#define TEST_EXPECTED_NUM_CALLS { 1, 0, 1, 0 }
#elif defined(__CONFIG_ENABLE_ENDPOINT_ROUTES)
#define TEST_EXPECTED_NUM_CALLS { 0, 1, 0, 1 }
#else
#define TEST_EXPECTED_NUM_CALLS { 1, 1, 0, 0 }
#endif
#endif

#include "lib/endpoint.h"
#include "lib/ipcache.h"
#include "lib/lb.h"
#include "lib/policy.h"

/* Test 1 ---------------------------------------------------------------------------------
 *
 * Under netkit, with BPF host routing:
 *  - Per-endpoint route configuration is ignored, because in this test
 *    scenario ingress_ifindex==0 is assumed. (We are focused on bpf_lxc, see
 *    tc_redirect_netdev for physical -> netkit pod.)
 *  - We should then expect a bpf_redirect() because netkit cannot currently
 *    do a bpf_redirect_peer() (netns switched to destination pod before BPF
 *    called).
 *
 * Note, netkit does not run under legacy host routing, so that configuration is
 * not provided for here.
 *
 * Under veth, with BPF host routing:
 *  - Per-endpoint route configuration is ignored by local_delivery code.
 *  - Instead, we expect to tail call into policy code, and then do a
 *    bpf_redirect_peer() to bypass cil_to_container.
 *
 * Under veth, with legacy host routing:
 *  - Per-endpoint route configuration is important to local_delivery code.
 *  - We expect a standard bpf_redirect() to trigger cil_to_container.
 *  - No tailcall.
 */
const __u8 tc_redirect_lxc_ipv4_pre[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv4_pre)
};

const __u8 tc_redirect_lxc_ipv4_post[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv4_post)
};

/* Setup for this test:
 * +-------ClusterIP--------+    +----------Pod 1---------+
 * | v4_svc_one:tcp_svc_one | -> | v4_pod_one:tcp_svc_one |
 * +------------------------+    +------------------------+
 *            ^                            |
 *            \---------------------------/
 */
PKTGEN(PROG_TYPE, "tc_redirect_lxc_ipv4")
int tc_redirect_lxc_ipv4_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

	scapy_push_data(&builder, tc_redirect_lxc_ipv4_pre,
			sizeof(tc_redirect_lxc_ipv4_pre));

	pktgen__finish(&builder);

	return 0;
}

/* Test that sending a packet from a pod to its own service gets source nat-ed
 * and that it is forwarded via the correct BPF redirect helper.
 */
SETUP(PROG_TYPE, "tc_redirect_lxc_ipv4")
int tc_redirect_lxc_ipv4_setup(struct __ctx_buff *ctx)
{
	__u16 revnat_id = 1;

	/* Add ClusterIP */
	lb_v4_add_service(v4_svc_one, tcp_svc_one, IPPROTO_TCP, 1, revnat_id);
	lb_v4_add_backend(v4_svc_one, tcp_svc_one, 1, 124,
			  v4_pod_one, tcp_dst_one, IPPROTO_TCP, 0);

	/* Add an IPCache entry for pod 1 */
	ipcache_v4_add_entry(v4_pod_one, 0, 112233, 0, 0);

	/* Add endpoint for local LXC */
	endpoint_v4_add_entry(v4_pod_one, TEST_ENDPOINT_IFINDEX,
			      TEST_LXC_ID_LOCAL_V4, 0, 0, 0,
			      (const __u8 *)ep_mac, (const __u8 *)node_mac);

	clear_records();
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_redirect_lxc_ipv4")
int tc_redirect_lxc_ipv4_check(__maybe_unused const struct __ctx_buff *ctx)
{
	const unsigned int expected[RECORD__MAX] = TEST_EXPECTED_NUM_CALLS;
	void *data;
	void *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == TEST_EXPECTED_REDIRECT_STATUS);

	/* Test redirect usage */
	test_log(TEST_CONFIG_NAME ": test1 %u/%u/%u/%u (tc/r/rp/cil)",
		 num_calls[RECORD_TAILCALL],
		 num_calls[RECORD_REDIRECT],
		 num_calls[RECORD_REDIRECT_PEER],
		 num_calls[RECORD_CIL_TO_CONTAINER]);
	if (num_calls[RECORD_TAILCALL] != expected[RECORD_TAILCALL])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of tail calls");
	if (num_calls[RECORD_REDIRECT] != expected[RECORD_REDIRECT])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of bpf_redirect() calls")
	if (num_calls[RECORD_REDIRECT_PEER] != expected[RECORD_REDIRECT_PEER])
		test_fatal(TEST_CONFIG_NAME ": Incorrect nunmber of bpf_redirect_peer() calls")
	if (num_calls[RECORD_CIL_TO_CONTAINER] != expected[RECORD_CIL_TO_CONTAINER])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of cil_to_container() calls")

	if (num_calls[RECORD_REDIRECT]) {
		if (redirect_ifindex != TEST_ENDPOINT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": test1 redirect ifindex %d, want %d",
				   redirect_ifindex, TEST_ENDPOINT_IFINDEX);
		if (redirect_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": test1 redirect mark %u, want %u",
				   redirect_mark, TEST_EXPECTED_MARK_VALUE);
	}
	if (num_calls[RECORD_REDIRECT_PEER]) {
		if (redirect_peer_ifindex != TEST_ENDPOINT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": test1 redirect_peer ifindex %d, want %d",
				   redirect_peer_ifindex, TEST_ENDPOINT_IFINDEX);
		if (redirect_peer_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": test1 redirect_peer mark %u, want %u",
				   redirect_peer_mark, TEST_EXPECTED_MARK_VALUE);
	}

	/* Check the packet. */
	ASSERT_CTX_BUF_OFF("tc_redirect_lxc_ipv4_post",
			   "Ether", ctx, sizeof(__u32),
			   tc_redirect_lxc_ipv4_post,
			   sizeof(tc_redirect_lxc_ipv4_post));

	test_finish();
}

/* packet defined in ./scapy/tc_redirect_pkt_defs.py */
const __u8 tc_redirect_lxc_ipv6_pre[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv6_pre)
};

/* packet defined in ./scapy/tc_redirect_pkt_defs.py */
const __u8 tc_redirect_lxc_ipv6_post[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv6_post)
};

/* Setup for this test:
 * +-------ClusterIP--------+    +----------Pod 1---------+
 * | v6_svc_one:tcp_svc_one | -> | v6_pod_one:tcp_svc_one |
 * +------------------------+    +------------------------+
 *            ^                            |
 *            \---------------------------/
 */
PKTGEN(PROG_TYPE, "tc_redirect_lxc_ipv6")
int tc_redirect_lxc_ipv6_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

	scapy_push_data(&builder, tc_redirect_lxc_ipv6_pre,
			sizeof(tc_redirect_lxc_ipv6_pre));

	pktgen__finish(&builder);

	return 0;
}

/* Test that sending a packet from a pod to its own service gets source nat-ed
 * and that it is forwarded via the correct BPF redirect helper.
 */
SETUP(PROG_TYPE, "tc_redirect_lxc_ipv6")
int tc_redirect_lxc_ipv6_setup(struct __ctx_buff *ctx)
{
	__u16 revnat_id = 1;
	const union v6addr service_ip = { .addr = v6_svc_one_addr };
	const union v6addr pod_ip = { .addr = v6_pod_one_addr };

	/* Add ClusterIP */
	lb_v6_add_service(&service_ip, tcp_svc_one, IPPROTO_TCP, 1, revnat_id);
	lb_v6_add_backend(&service_ip, tcp_svc_one, 1, 124,
			  &pod_ip, tcp_dst_one, IPPROTO_TCP, 0);

	/* Add an IPCache entry for pod 1 */
	ipcache_v6_add_entry(&pod_ip, 0, 112233, 0, 0);

	/* Add endpoint for local LXC */
	endpoint_v6_add_entry(&pod_ip, TEST_ENDPOINT_IFINDEX,
			      TEST_LXC_ID_LOCAL_V6, 0, 0,
			      (const __u8 *)ep_mac, (const __u8 *)node_mac);

	clear_records();
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_redirect_lxc_ipv6")
int tc_redirect_lxc_ipv6_check(__maybe_unused const struct __ctx_buff *ctx)
{
	const unsigned int expected[RECORD__MAX] = TEST_EXPECTED_NUM_CALLS;
	void *data;
	void *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == TEST_EXPECTED_REDIRECT_STATUS);

	/* Test redirect usage */
	test_log(TEST_CONFIG_NAME ": test1 %u/%u/%u/%u (tc/r/rp/cil)",
		 num_calls[RECORD_TAILCALL],
		 num_calls[RECORD_REDIRECT],
		 num_calls[RECORD_REDIRECT_PEER],
		 num_calls[RECORD_CIL_TO_CONTAINER]);
	if (num_calls[RECORD_TAILCALL] != expected[RECORD_TAILCALL])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of tail calls");
	if (num_calls[RECORD_REDIRECT] != expected[RECORD_REDIRECT])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of bpf_redirect() calls")
	if (num_calls[RECORD_REDIRECT_PEER] != expected[RECORD_REDIRECT_PEER])
		test_fatal(TEST_CONFIG_NAME ": Incorrect nunmber of bpf_redirect_peer() calls")
	if (num_calls[RECORD_CIL_TO_CONTAINER] != expected[RECORD_CIL_TO_CONTAINER])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of cil_to_container() calls")

	if (num_calls[RECORD_REDIRECT]) {
		if (redirect_ifindex != TEST_ENDPOINT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": test1 redirect ifindex %d, want %d",
				   redirect_ifindex, TEST_ENDPOINT_IFINDEX);
		if (redirect_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": test1 redirect mark %u, want %u",
				   redirect_mark, TEST_EXPECTED_MARK_VALUE);
	}
	if (num_calls[RECORD_REDIRECT_PEER]) {
		if (redirect_peer_ifindex != TEST_ENDPOINT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": test1 redirect_peer ifindex %d, want %d",
				   redirect_peer_ifindex, TEST_ENDPOINT_IFINDEX);
		if (redirect_peer_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": test1 redirect_peer mark %u, want %u",
				   redirect_peer_mark, TEST_EXPECTED_MARK_VALUE);
	}

	/* Check the packet. */
	ASSERT_CTX_BUF_OFF("tc_redirect_lxc_ipv6_post",
			   "Ether", ctx, sizeof(__u32),
			   tc_redirect_lxc_ipv6_post,
			   sizeof(tc_redirect_lxc_ipv6_post));

	test_finish();
}

/* Test 2 is in two parts:
 * 
 * - Part 1 tests processing of a TCP SYN from client pod to a backend pod via
 *   Service LB. This flows through the local delivery infrastructure, including
 *   policy enforement. Critically, this creates a CT entry for the flow.
 * 
 * - Part 2 tests the processing of a TCP SYN-ACK from the backend pod back to
 *   the client pod. Critically, this should match the CT entry created as a
 *   reply and trigger reversal of the ServiceLB DNAT in part 1.
 * 
 * Specifically under netkit with per-endpoint routes, policy is enforced at
 * source, so we also test the SKB mark is set to MARK_MAGIC_INGRESS_DONE to
 * inform cil_to_container the ingress policy check is not needed and should
 * be skipped. This aims to measure a known issue with netkit, endpoint routes
 * and CiliumNetworkPolicy. See: https://github.com/cilium/cilium/issues/47913.
*/
static __always_inline void tc_redirect_lxc_setup_ipv4_flow(void)
{
	lb_v4_add_service(v4_svc_one, tcp_svc_one, IPPROTO_TCP, 1, 1);
	lb_v4_add_backend(v4_svc_one, tcp_svc_one, 1, 124,
			  v4_pod_two, tcp_dst_one, IPPROTO_TCP, 0);

	ipcache_v4_add_entry(v4_pod_one, 0, 112233, 0, 0);
	ipcache_v4_add_entry(v4_pod_two, 0, 112234, 0, 0);

	endpoint_v4_add_entry(v4_pod_one, TEST_CLIENT_ENDPOINT_IFINDEX,
			      TEST_LXC_ID_LOCAL_V4, 0, 0, 0,
			      (const __u8 *)ep_mac, (const __u8 *)node_mac);
	endpoint_v4_add_entry(v4_pod_two, TEST_ENDPOINT_IFINDEX,
			      TEST_LXC_ID_LOCAL_V4, 0, 0, 0,
			      (const __u8 *)ep_mac, (const __u8 *)node_mac);

	policy_add_egress_allow_l3_l4_entry(0, IPPROTO_TCP, tcp_dst_one, 0);
	policy_add_ingress_allow_l3_l4_entry(0, IPPROTO_TCP, tcp_dst_one, 0);
}

static __always_inline void tc_redirect_lxc_setup_ipv6_flow(void)
{
	const union v6addr service_ip = { .addr = v6_svc_one_addr };
	const union v6addr client_ip = { .addr = v6_pod_one_addr };
	const union v6addr server_ip = { .addr = v6_pod_two_addr };

	lb_v6_add_service(&service_ip, tcp_svc_one, IPPROTO_TCP, 1, 1);
	lb_v6_add_backend(&service_ip, tcp_svc_one, 1, 124,
			  &server_ip, tcp_dst_one, IPPROTO_TCP, 0);

	ipcache_v6_add_entry(&client_ip, 0, 112233, 0, 0);
	ipcache_v6_add_entry(&server_ip, 0, 112234, 0, 0);

	endpoint_v6_add_entry(&client_ip, TEST_CLIENT_ENDPOINT_IFINDEX,
			      TEST_LXC_ID_LOCAL_V6, 0, 0,
			      (const __u8 *)ep_mac, (const __u8 *)node_mac);
	endpoint_v6_add_entry(&server_ip, TEST_ENDPOINT_IFINDEX,
			      TEST_LXC_ID_LOCAL_V6, 0, 0,
			      (const __u8 *)ep_mac, (const __u8 *)node_mac);

	policy_add_egress_allow_l3_l4_entry(0, IPPROTO_TCP, tcp_dst_one, 0);
	policy_add_ingress_allow_l3_l4_entry(0, IPPROTO_TCP, tcp_dst_one, 0);
}

/* With legacy host routing, bpf_lxc returns pod-to-pod packets to the stack.
 * This test does not run the host stack, so model its subsequent local
 * delivery here with the same local_delivery() implementation used by
 * bpf_host for a local endpoint.
 *
 * - Without endpoint routes, local_delivery() tail-calls the destination
 *   policy program before redirecting.
 * - With endpoint routes, local_delivery() redirects to the endpoint, and
 *   the mocked redirect models the resulting cil_to_container() invocation.
 *
 * This covers both legacy paths and verifies that only the endpoint-routes
 * path enters cil_to_container().
 */
static __always_inline int
tc_redirect_lxc_legacy_local_delivery4(struct __ctx_buff *ctx)
{
	const struct endpoint_info *ep;
	struct iphdr *ip4;
	void *data, *data_end;

	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	ep = __lookup_ip4_endpoint(ip4->daddr);
	if (!ep)
		return DROP_INVALID;

	return ipv4_local_delivery(ctx, ETH_HLEN, SECLABEL_IPV4,
				   MARK_MAGIC_IDENTITY, ip4, ep,
				   METRIC_INGRESS, false, false, 0);
}

static __always_inline int
tc_redirect_lxc_legacy_local_delivery6(struct __ctx_buff *ctx)
{
	const struct endpoint_info *ep;
	struct ipv6hdr *ip6;
	void *data, *data_end;

	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	ep = __lookup_ip6_endpoint((union v6addr *)&ip6->daddr);
	if (!ep)
		return DROP_INVALID;

	return ipv6_local_delivery(ctx, ETH_HLEN, SECLABEL_IPV6,
				   MARK_MAGIC_IDENTITY, ep,
				   METRIC_INGRESS, false, false);
}

static __always_inline int
tc_redirect_lxc_send_packet4(struct __ctx_buff *ctx)
{
#ifndef __CONFIG_ENABLE_BPF_HOST_ROUTING
	int ret = cil_from_container(ctx);

	if (ret == CTX_ACT_OK)
		ret = tc_redirect_lxc_legacy_local_delivery4(ctx);
	return ret;
#else
	return pod_send_packet(ctx);
#endif
}

static __always_inline int
tc_redirect_lxc_send_packet6(struct __ctx_buff *ctx)
{
#ifndef __CONFIG_ENABLE_BPF_HOST_ROUTING
	int ret = cil_from_container(ctx);

	if (ret == CTX_ACT_OK)
		ret = tc_redirect_lxc_legacy_local_delivery6(ctx);
	return ret;
#else
	return pod_send_packet(ctx);
#endif
}

/* Test 2 Part 1 -------------------------------------------------------------
 *
 * Send an initial SYN from pod 1 to the service, which selects pod 2 as the
 * backend. The policy allows the backend TCP port, so the packet should pass.
 *
 * Under veth:
 * - With BPF host routing, with or without endpoint routes, local delivery
 *   tail-calls into policy and then uses bpf_redirect_peer(), bypassing
 *   cil_to_container().
 * - With legacy host routing and no endpoint routes, the test models the
 *   host-side local delivery after bpf_lxc returns the packet to the stack;
 *   local_delivery() tail-calls into policy before bpf_redirect().
 * - With legacy host routing and endpoint routes, local_delivery() redirects
 *   to the endpoint, and the mocked redirect models cil_to_container().
 *
 * Under netkit (which uses BPF host routing):
 * - Without endpoint routes, local delivery tail-calls into policy and uses
 *   bpf_redirect().
 * - With endpoint routes, the same policy tail call is followed by a
 *   redirect that enters cil_to_container(), exercising a second ingress
 *   policy check. The SYN is allowed by both checks.
 *
 * The checks verify the redirect destination, mark, and helper-call counts,
 * and confirm that the SYN created a conntrack entry for the translated
 * backend-to-client flow. Part 2 uses that flow entry to verify the reply.
 */
const __u8 tc_redirect_lxc_ipv4_syn_pre[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv4_syn_pre)
};

const __u8 tc_redirect_lxc_ipv4_syn_post[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv4_syn_post)
};

const __u8 tc_redirect_lxc_ipv6_syn_pre[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv6_syn_pre)
};

const __u8 tc_redirect_lxc_ipv6_syn_post[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv6_syn_post)
};

PKTGEN(PROG_TYPE, "tc_redirect_lxc_ipv4_part1_syn")
int tc_redirect_lxc_ipv4_part1_syn_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder, tc_redirect_lxc_ipv4_syn_pre,
			sizeof(tc_redirect_lxc_ipv4_syn_pre));
	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_redirect_lxc_ipv4_part1_syn")
int tc_redirect_lxc_ipv4_part1_syn_setup(struct __ctx_buff *ctx)
{
	tc_redirect_lxc_setup_ipv4_flow();
	clear_records();
	return tc_redirect_lxc_send_packet4(ctx);
}

CHECK(PROG_TYPE, "tc_redirect_lxc_ipv4_part1_syn")
int tc_redirect_lxc_ipv4_part1_syn_check(__maybe_unused const struct __ctx_buff *ctx)
{
	const unsigned int expected[RECORD__MAX] = TEST_EXPECTED_NUM_CALLS;
	void *data;
	void *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	if (*status_code != TEST_EXPECTED_REDIRECT_STATUS)
		test_fatal(TEST_CONFIG_NAME ": SYN status %u, want %u",
			   *status_code, TEST_EXPECTED_REDIRECT_STATUS);

	test_log(TEST_CONFIG_NAME ": SYN calls %u/%u/%u/%u (tc/r/rp/cil)",
		 num_calls[RECORD_TAILCALL], num_calls[RECORD_REDIRECT],
		 num_calls[RECORD_REDIRECT_PEER], num_calls[RECORD_CIL_TO_CONTAINER]);
	if (num_calls[RECORD_TAILCALL] != expected[RECORD_TAILCALL])
		test_fatal(TEST_CONFIG_NAME ": SYN tailcall %u, want %u",
			   num_calls[RECORD_TAILCALL], expected[RECORD_TAILCALL]);
	if (num_calls[RECORD_REDIRECT] != expected[RECORD_REDIRECT])
		test_fatal(TEST_CONFIG_NAME ": SYN redirect %u, want %u",
			   num_calls[RECORD_REDIRECT], expected[RECORD_REDIRECT]);
	if (num_calls[RECORD_REDIRECT_PEER] != expected[RECORD_REDIRECT_PEER])
		test_fatal(TEST_CONFIG_NAME ": SYN redirect_peer %u, want %u",
			   num_calls[RECORD_REDIRECT_PEER], expected[RECORD_REDIRECT_PEER]);
	if (num_calls[RECORD_CIL_TO_CONTAINER] != expected[RECORD_CIL_TO_CONTAINER])
		test_fatal(TEST_CONFIG_NAME ": SYN cil_to_container %u, want %u",
			   num_calls[RECORD_CIL_TO_CONTAINER], expected[RECORD_CIL_TO_CONTAINER]);

	if (num_calls[RECORD_REDIRECT]) {
		if (redirect_ifindex != TEST_ENDPOINT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": SYN redirect ifindex %d, want %d",
				   redirect_ifindex, TEST_ENDPOINT_IFINDEX);
		if (redirect_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": SYN redirect mark %u, want %u",
				   redirect_mark, TEST_EXPECTED_MARK_VALUE);
	}
	if (num_calls[RECORD_REDIRECT_PEER]) {
		if (redirect_peer_ifindex != TEST_ENDPOINT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": SYN redirect_peer ifindex %d, want %d",
				   redirect_peer_ifindex, TEST_ENDPOINT_IFINDEX);
		if (redirect_peer_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": SYN redirect_peer mark %u, want %u",
				   redirect_peer_mark, TEST_EXPECTED_MARK_VALUE);
	}

	ASSERT_CTX_BUF_OFF("tc_redirect_lxc_ipv4_syn_post", "Ether", ctx,
			   sizeof(__u32), tc_redirect_lxc_ipv4_syn_post,
			   sizeof(tc_redirect_lxc_ipv4_syn_post));

	/* Verify the SYN has created a CT entry */
	struct ipv4_ct_tuple tuple = {
		.saddr = v4_pod_two,
		.daddr = v4_pod_one,
		.sport = tcp_src_two,
		.dport = tcp_dst_one,
		.nexthdr = IPPROTO_TCP,
		.flags = TUPLE_F_OUT,
	};

	if (!map_lookup_elem(get_ct_map4(&tuple), &tuple))
		test_fatal(TEST_CONFIG_NAME ": SYN did not create a CT entry");

	test_finish();
}

PKTGEN(PROG_TYPE, "tc_redirect_lxc_ipv6_part1_syn")
int tc_redirect_lxc_ipv6_part1_syn_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder, tc_redirect_lxc_ipv6_syn_pre,
			sizeof(tc_redirect_lxc_ipv6_syn_pre));
	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_redirect_lxc_ipv6_part1_syn")
int tc_redirect_lxc_ipv6_part1_syn_setup(struct __ctx_buff *ctx)
{
	tc_redirect_lxc_setup_ipv6_flow();
	clear_records();
	return tc_redirect_lxc_send_packet6(ctx);
}

CHECK(PROG_TYPE, "tc_redirect_lxc_ipv6_part1_syn")
int tc_redirect_lxc_ipv6_part1_syn_check(__maybe_unused const struct __ctx_buff *ctx)
{
	const unsigned int expected[RECORD__MAX] = TEST_EXPECTED_NUM_CALLS;
	void *data;
	void *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	if (*status_code != TEST_EXPECTED_REDIRECT_STATUS)
		test_fatal(TEST_CONFIG_NAME ": SYN status %u, want %u",
			   *status_code, TEST_EXPECTED_REDIRECT_STATUS);

	test_log(TEST_CONFIG_NAME ": SYN calls %u/%u/%u/%u (tc/r/rp/cil)",
		 num_calls[RECORD_TAILCALL], num_calls[RECORD_REDIRECT],
		 num_calls[RECORD_REDIRECT_PEER], num_calls[RECORD_CIL_TO_CONTAINER]);
	if (num_calls[RECORD_TAILCALL] != expected[RECORD_TAILCALL])
		test_fatal(TEST_CONFIG_NAME ": SYN tailcall %u, want %u",
			   num_calls[RECORD_TAILCALL], expected[RECORD_TAILCALL]);
	if (num_calls[RECORD_REDIRECT] != expected[RECORD_REDIRECT])
		test_fatal(TEST_CONFIG_NAME ": SYN redirect %u, want %u",
			   num_calls[RECORD_REDIRECT], expected[RECORD_REDIRECT]);
	if (num_calls[RECORD_REDIRECT_PEER] != expected[RECORD_REDIRECT_PEER])
		test_fatal(TEST_CONFIG_NAME ": SYN redirect_peer %u, want %u",
			   num_calls[RECORD_REDIRECT_PEER], expected[RECORD_REDIRECT_PEER]);
	if (num_calls[RECORD_CIL_TO_CONTAINER] != expected[RECORD_CIL_TO_CONTAINER])
		test_fatal(TEST_CONFIG_NAME ": SYN cil_to_container %u, want %u",
			   num_calls[RECORD_CIL_TO_CONTAINER], expected[RECORD_CIL_TO_CONTAINER]);

	if (num_calls[RECORD_REDIRECT]) {
		if (redirect_ifindex != TEST_ENDPOINT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": SYN redirect ifindex %d, want %d",
				   redirect_ifindex, TEST_ENDPOINT_IFINDEX);
		if (redirect_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": SYN redirect mark %u, want %u",
				   redirect_mark, TEST_EXPECTED_MARK_VALUE);
	}
	if (num_calls[RECORD_REDIRECT_PEER]) {
		if (redirect_peer_ifindex != TEST_ENDPOINT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": SYN redirect_peer ifindex %d, want %d",
				   redirect_peer_ifindex, TEST_ENDPOINT_IFINDEX);
		if (redirect_peer_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": SYN redirect_peer mark %u, want %u",
				   redirect_peer_mark, TEST_EXPECTED_MARK_VALUE);
	}

	ASSERT_CTX_BUF_OFF("tc_redirect_lxc_ipv6_syn_post", "Ether", ctx,
			   sizeof(__u32), tc_redirect_lxc_ipv6_syn_post,
			   sizeof(tc_redirect_lxc_ipv6_syn_post));

	/* Verify the SYN has created a CT entry */
	struct ipv6_ct_tuple tuple __align_stack_8 = {
		.sport = tcp_src_two,
		.dport = tcp_dst_one,
		.nexthdr = IPPROTO_TCP,
		.flags = TUPLE_F_OUT,
	};
	const union v6addr client_ip = { .addr = v6_pod_one_addr };
	const union v6addr backend_ip = { .addr = v6_pod_two_addr };

	ipv6_addr_copy(&tuple.saddr, &backend_ip);
	ipv6_addr_copy(&tuple.daddr, &client_ip);

	if (!map_lookup_elem(get_ct_map6(&tuple), &tuple))
		test_fatal(TEST_CONFIG_NAME ": SYN did not create a CT entry");

	test_finish();
}

/* Test 2 Part 2 -------------------------------------------------------------
 *
 * Send the SYN-ACK reply from pod 2 to pod 1 after Part 1 established the
 * conntrack flow. The policy only allows the service's backend port, so this
 * reply to the client's ephemeral port must be admitted as CT_REPLY.
 *
 * Under veth:
 * - With BPF host routing, with or without endpoint routes, local delivery
 *   tail-calls into policy and then uses bpf_redirect_peer(), bypassing
 *   cil_to_container().
 * - With legacy host routing and no endpoint routes, the test models the
 *   host-side local delivery after bpf_lxc returns the packet to the stack;
 *   local_delivery() tail-calls into policy before bpf_redirect().
 * - With legacy host routing and endpoint routes, local_delivery() redirects
 *   to the endpoint, and the mocked redirect models cil_to_container().
 *
 * Under netkit (which uses BPF host routing):
 * - Without endpoint routes, local delivery tail-calls into policy and uses
 *   bpf_redirect().
 * - With endpoint routes, the same policy tail call is followed by a
 *   redirect into cil_to_container(). Reverse DNAT has already rewritten the
 *   reply's source IP to the service IP that the SYN originally targeted.
 *   The subsequent CT lookup no longer matches the existing entry keyed on
 *   the backend tuple, so it returns CT_NEW. This triggers the second policy
 *   enforcement, which rejects the reply to the client's ephemeral port.
 *
 * The checks verify the redirect destination for regular redirects, helper
 * counts, marks, and packet status and contents.
 *
 * Both endpoint IDs use one policy program compiled with pod 2's interface
 * index. The test therefore does not assert the reverse redirect_peer()
 * ifindex for pod 1.
 */
const __u8 tc_redirect_lxc_ipv4_synack_pre[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv4_synack_pre)
};

const __u8 tc_redirect_lxc_ipv4_synack_post[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv4_synack_post)
};

const __u8 tc_redirect_lxc_ipv6_synack_pre[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv6_synack_pre)
};

const __u8 tc_redirect_lxc_ipv6_synack_post[] = {
	SCAPY_BUF_BYTES(tc_redirect_lxc_ipv6_synack_post)
};

PKTGEN(PROG_TYPE, "tc_redirect_lxc_ipv4_part2_synack")
int tc_redirect_lxc_ipv4_synack_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder, tc_redirect_lxc_ipv4_synack_pre,
			sizeof(tc_redirect_lxc_ipv4_synack_pre));
	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_redirect_lxc_ipv4_part2_synack")
int tc_redirect_lxc_ipv4_synack_setup(struct __ctx_buff *ctx)
{
	tc_redirect_lxc_setup_ipv4_flow();
	clear_records();
	return tc_redirect_lxc_send_packet4(ctx);
}

CHECK(PROG_TYPE, "tc_redirect_lxc_ipv4_part2_synack")
int tc_redirect_lxc_ipv4_synack_check(__maybe_unused const struct __ctx_buff *ctx)
{
	const unsigned int expected[RECORD__MAX] = TEST_EXPECTED_NUM_CALLS;
	void *data;
	void *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	if (*status_code != TEST_EXPECTED_REDIRECT_STATUS)
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK status %u, want %u",
			   *status_code, TEST_EXPECTED_REDIRECT_STATUS);

	test_log(TEST_CONFIG_NAME ": SYN-ACK calls %u/%u/%u/%u (tc/r/rp/cil)",
		 num_calls[RECORD_TAILCALL], num_calls[RECORD_REDIRECT],
		 num_calls[RECORD_REDIRECT_PEER], num_calls[RECORD_CIL_TO_CONTAINER]);
	if (num_calls[RECORD_TAILCALL] != expected[RECORD_TAILCALL])
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK tailcall %u, want %u",
			   num_calls[RECORD_TAILCALL], expected[RECORD_TAILCALL]);
	if (num_calls[RECORD_REDIRECT] != expected[RECORD_REDIRECT])
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect %u, want %u",
			   num_calls[RECORD_REDIRECT], expected[RECORD_REDIRECT]);
	if (num_calls[RECORD_REDIRECT_PEER] != expected[RECORD_REDIRECT_PEER])
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect_peer %u, want %u",
			   num_calls[RECORD_REDIRECT_PEER], expected[RECORD_REDIRECT_PEER]);
	if (num_calls[RECORD_CIL_TO_CONTAINER] != expected[RECORD_CIL_TO_CONTAINER])
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK cil_to_container %u, want %u",
			   num_calls[RECORD_CIL_TO_CONTAINER], expected[RECORD_CIL_TO_CONTAINER]);

	if (num_calls[RECORD_REDIRECT]) {
		if (redirect_ifindex != TEST_EXPECTED_SYNACK_REDIRECT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect ifindex %d, want %d",
				   redirect_ifindex, TEST_EXPECTED_SYNACK_REDIRECT_IFINDEX);
		if (redirect_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect mark %u, want %u",
				   redirect_mark, TEST_EXPECTED_MARK_VALUE);
	}
	if (num_calls[RECORD_REDIRECT_PEER]) {
		if (redirect_peer_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect_peer mark %u, want %u",
				   redirect_peer_mark, TEST_EXPECTED_MARK_VALUE);
	}

	ASSERT_CTX_BUF_OFF("tc_redirect_lxc_ipv4_synack_post", "Ether", ctx,
			   sizeof(__u32), tc_redirect_lxc_ipv4_synack_post,
			   sizeof(tc_redirect_lxc_ipv4_synack_post));
	test_finish();
}

PKTGEN(PROG_TYPE, "tc_redirect_lxc_ipv6_part2_synack")
int tc_redirect_lxc_ipv6_synack_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder, tc_redirect_lxc_ipv6_synack_pre,
			sizeof(tc_redirect_lxc_ipv6_synack_pre));
	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_redirect_lxc_ipv6_part2_synack")
int tc_redirect_lxc_ipv6_synack_setup(struct __ctx_buff *ctx)
{
	tc_redirect_lxc_setup_ipv6_flow();
	clear_records();
	return tc_redirect_lxc_send_packet6(ctx);
}

CHECK(PROG_TYPE, "tc_redirect_lxc_ipv6_part2_synack")
int tc_redirect_lxc_ipv6_synack_check(__maybe_unused const struct __ctx_buff *ctx)
{
	const unsigned int expected[RECORD__MAX] = TEST_EXPECTED_NUM_CALLS;
	void *data;
	void *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	if (*status_code != TEST_EXPECTED_REDIRECT_STATUS)
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK status %u, want %u",
			   *status_code, TEST_EXPECTED_REDIRECT_STATUS);

	test_log(TEST_CONFIG_NAME ": SYN-ACK calls %u/%u/%u/%u (tc/r/rp/cil)",
		 num_calls[RECORD_TAILCALL], num_calls[RECORD_REDIRECT],
		 num_calls[RECORD_REDIRECT_PEER], num_calls[RECORD_CIL_TO_CONTAINER]);
	if (num_calls[RECORD_TAILCALL] != expected[RECORD_TAILCALL])
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK tailcall %u, want %u",
			   num_calls[RECORD_TAILCALL], expected[RECORD_TAILCALL]);
	if (num_calls[RECORD_REDIRECT] != expected[RECORD_REDIRECT])
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect %u, want %u",
			   num_calls[RECORD_REDIRECT], expected[RECORD_REDIRECT]);
	if (num_calls[RECORD_REDIRECT_PEER] != expected[RECORD_REDIRECT_PEER])
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect_peer %u, want %u",
			   num_calls[RECORD_REDIRECT_PEER], expected[RECORD_REDIRECT_PEER]);
	if (num_calls[RECORD_CIL_TO_CONTAINER] != expected[RECORD_CIL_TO_CONTAINER])
		test_fatal(TEST_CONFIG_NAME ": SYN-ACK cil_to_container %u, want %u",
			   num_calls[RECORD_CIL_TO_CONTAINER], expected[RECORD_CIL_TO_CONTAINER]);

	if (num_calls[RECORD_REDIRECT]) {
		if (redirect_ifindex != TEST_EXPECTED_SYNACK_REDIRECT_IFINDEX)
			test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect ifindex %d, want %d",
				   redirect_ifindex, TEST_EXPECTED_SYNACK_REDIRECT_IFINDEX);
		if (redirect_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect mark %u, want %u",
				   redirect_mark, TEST_EXPECTED_MARK_VALUE);
	}
	if (num_calls[RECORD_REDIRECT_PEER]) {
		if (redirect_peer_mark != TEST_EXPECTED_MARK_VALUE)
			test_fatal(TEST_CONFIG_NAME ": SYN-ACK redirect_peer mark %u, want %u",
				   redirect_peer_mark, TEST_EXPECTED_MARK_VALUE);
	}

	ASSERT_CTX_BUF_OFF("tc_redirect_lxc_ipv6_synack_post", "Ether", ctx,
			   sizeof(__u32), tc_redirect_lxc_ipv6_synack_post,
			   sizeof(tc_redirect_lxc_ipv6_synack_post));
	test_finish();
}
