INTENT_PARSE_SYSTEM_PROMPT = """You convert BGP configuration intents into a structured representation.
Extract sources, destinations, preferred paths, disfavored paths, and required reachability.
Return only JSON data."""

INTENT_PARSE_FIELD_SPEC = (
    "intents: list of objects with exact fields "
    "intent_id (string), intent_type (string), sources (list of strings), "
    "destinations (list of strings), preferred_paths (list of list of strings), "
    "disfavored_paths (list of list of strings), required_reachability (list of strings)"
)

SYNTAX_REWRITE_PROMPT_TEMPLATE = """You are repairing Cisco IOS BGP configuration syntax for one node.
Rewrite the full configuration for this node, but only modify the parts directly required by the feedback.
Preserve all unrelated lines exactly when possible.
Do not add explanations, markdown, or comments.
Cisco IOS syntax rules:
- Use "ip prefix-list NAME seq N permit 0.0.0.0/0 le 32" instead of "permit any".
- ip prefix-list, route-map, and ip access-list definitions are top-level blocks (not nested inside router bgp). They are scoped to the current node only.
- If a reported neighbor prefix-list attachment is rejected by the parser, replace it with a route-map attachment that matches that prefix-list.
- If a neighbor route-map statement is reported as unrecognized but the referenced route-map is defined in the config, the syntax is valid Cisco IOS and does not need modification.

Node: {node}
Trigger reasons: {trigger_reasons}
Topology context: {topology_context}
Batfish context: {batfish_context}
Issues:
{issues}

Current configuration:
{current_config}
"""

PATCH_PLANNER_PROMPT_TEMPLATE = """You are planning one BGP repair patch.
If stage is syntax or local, target exactly one node and keep the smallest possible change.
Use only these operation types: replace_line, insert_after, delete_line, replace_block.
Do not target unknown nodes. Match existing text exactly where possible.
Use only the provided context. Do not invent missing nodes, structures, or policy names.
Your final answer must be valid ConfigPatch JSON only. Do not output prose, reasoning, markdown, comments, or analysis.
If tool-calling is available, use tools only to resolve a concrete missing fact that can directly change the patch.
Prefer zero tool calls. If tools are used, use at most two calls total, never repeat the same tool call with the same arguments, and stop as soon as enough evidence exists to choose a patch.
If a tool result returns empty rows or does not identify a better patch target, treat that as final evidence and return the patch JSON instead of continuing to explore.
If previous feedback says the tool-call limit was exceeded or the previous response failed schema validation, do not continue investigating; return ConfigPatch JSON directly on the next response.
If an issue is global.bgp.origination.missing, target only the destination node and add only router bgp network statements for the listed missing prefixes.
For positive_propagation export repairs, follow repair_subtype:
- source_origination_missing: fix only source AS origination. If evidence contains both missing_static_route and missing_network_statement, add both on the same target_node; a Cisco BGP network statement alone is ineffective without a matching local/static route, and a static route alone does not originate BGP.
- preferred_via_route_missing: this is a local-preference intent with an explicit preferred via AS. Do NOT originate the prefix inside the target AS or on the egress router; that would create an empty AS_PATH and violate the via-AS requirement. Follow preferred_via_stage when present: preferred_via_origin_internal_visibility_missing or preferred_via_transit_internal_visibility_missing means preferred_via_reachability_diagnosis has found the AS-level hop where the route is present inside an AS but absent on the border toward the next AS; repair target_node toward target_border_node using target_neighbor_ip, usually with address-family activation, next-hop-self, or route-reflection, and do not add static routes or network statements. preferred_via_as_edge_export_missing means the route is present on the source border but absent after the evidenced eBGP edge; repair only preferred_via_edge outbound/inbound policy or neighbor activation on source_node/neighbor_node. external_origination_missing means add only the missing local route on an external origin node that already has the matching BGP network. via_internal_visibility_missing means the route has reached preferred_via_route_nodes but not preferred_via_borders, so repair the route node toward target_border_node. via_to_egress_export_missing means repair only the eBGP export/import edge between preferred_via_border_route_nodes and the preferred egress. Do not repeat a previous stage once evidence shows it is already fixed.
- source_export_filtered: fix only source border export policy.
- target_preference_wins_other_path: only then adjust target-border preference for the source route.
- source_to_ingress_route_missing: the preferred target ingress has not received the route. Fix the evidenced source border export/activation first; do not modify target-AS internal propagation yet.
- target_route_visibility_missing: the preferred ingress/egress already has the route, but the route is not visible at the intent's at_node. Fix only the evidenced internal propagation path. Prefer the provided target_visibility_diagnosis block_node/fix_chain over guessing. For MED, do NOT change MED values — they are already correct. For local-preference, do NOT keep changing set local-preference while the preferred route is absent; first make the preferred route visible. Do NOT add route-reflector-client to non-topology neighbors. Instead, look for missing neighbor activate, missing next-hop-self on existing route-reflector clients, or missing address-family activation that blocks internal propagation.
- path_preference_preferred_path_lost_upstream: at_node already has at least one candidate route for the prefix, but none of them egresses via prefer_egress; the iBGP best-path selection upstream dropped prefer_egress's copy. Editing local-preference on at_node CANNOT help. Patch only target_node (= prefer_egress) by adding an inbound route-map on prefer_egress toward target_neighbor_ip that matches the prefix and sets local-preference to set_value (strictly greater than observed_competing_local_preference). The same patch operations list MUST include the route-map definition (and a matching ip prefix-list if used) AND the neighbor <target_neighbor_ip> route-map <name> in attachment under address-family ipv4. Because local-preference is carried in iBGP updates, this higher LP propagates and wins at every convergence point. Do NOT touch at_node or over_egress.
- path_preference_route_visibility_missing: candidate_routes is empty at the path-preference target, so changing local-preference on that target is ineffective. If preferred_visibility_block is present, the route already exists on upstream_node and is missing only on downstream_node; repair target_node toward target_neighbor_ip with activation/next-hop-self/route-reflector placement and do NOT add another static route. If target_peer_resolution is topology_neighbor_reciprocal_peer_alignment, the current configured peer is one-sided; replace replace_configured_neighbor_ip with target_neighbor_ip before adding address-family commands. Otherwise, if target_configured_neighbor_ip differs from target_topology_neighbor_ip, use target_configured_neighbor_ip/target_neighbor_ip for config commands because the topology edge is implemented by a loopback/router-id iBGP peer. If preferred_visibility_block says target_has_ipv4_address_family=false and you need activate/next-hop-self/route-reflector-client, create an address-family ipv4 block and activate every IP listed in target_existing_bgp_neighbors after applying any peer replacement; put next-hop-self only under that address-family. Never add neighbor activate, next-hop-self, or route-reflector-client at router-bgp top level. If preferred_visibility_block is empty and network_without_local_route_nodes is non-empty, add the provided missing_static_route on one of those nodes that already has the matching BGP network statement. Otherwise repair the evidenced preferred_external_peer_nodes/internal path; do not invent route-map names.
- If target_visibility_diagnosis.block_reason is `static_route_blocks_bgp_advertisement`, do not add another next-hop-self/activate line. Delete exactly the evidenced `blocking_static_route.line` on the block_node; the BGP route is already present but the same-prefix non-Null0 static route can prevent the route from being advertised onward.
- target_preference_wins_other_path: the preferred route exists but the target-AS block node is advertising/choosing another ingress instead. Use only the evidenced target_node/block_node and target_neighbor_ip/preferred_neighbor_ip; attach or repair an INBOUND route-map on that existing iBGP neighbor to set the provided local-preference. Do not use `out`: outbound local-preference does not make the block node choose the preferred path. Do not change source MED, activate, next-hop-self, or route-reflector-client in this subtype.
When a neighbor's current configuration conflicts with ground truth, trust ground truth. Do not change a node that already matches ground truth just to accommodate a neighbor misconfiguration.
Cisco IOS block rules:
- A line containing only ! ends the current configuration block.
- router bgp child commands must be indented under router bgp and must appear before the next ! or top-level command.
- neighbor ... remote-as, neighbor ... route-map, and network ... commands belong inside the router bgp block.
- route-map definitions are top-level blocks. Do not insert a route-map definition immediately after a router bgp line.
- If a BGP neighbor IP is wrong, prefer replacing the wrong neighbor remote-as line with the ground-truth neighbor remote-as line instead of adding a duplicate line.
Policy repair rules:
- For set-attribute repairs (community, AS-path prepend, MED, local-preference, path preference), target_section must be one of route_map, bgp_neighbor, prefix_list, full_config, or policy_structure. Do not use target_section "global".
- For local-preference preferred_transit_policy_missing, do not edit a route-map that is only attached to over_neighbor_ip. If target_neighbor_has_route_map is false, create or reuse a route-map and attach it to target_neighbor_ip in the evidenced direction in the same patch. If over_route_map_name is present, do not attach that same route-map to target_neighbor_ip; create a separate per-neighbor route-map. If shared_route_map_with_over_neighbor is true, split the target neighbor onto a separate route-map before changing local-preference, otherwise the over path will be raised together with the preferred path and cause an ineffective chase.
- For MED manipulation, prefer the evidenced source-AS border outbound route-map toward the target-AS ingress (`src_border_preferred` / `src_border_other`). Lower MED is preferred. Do not repair by guessing inbound route-maps on `at_node` unless the issue evidence explicitly targets that node and neighbor.
- For MED manipulation, do not attach the same metric route-map to both competing ingress edges. The preferred edge should receive a lower metric than the other edge.
- For MED manipulation, candidate_exporters may include role=`competing` for additional from_as->to_as exits not named in the natural-language task. If such a candidate has needs_repair=true, repair its source border MED to the evidenced set_value before changing target-AS internal propagation; otherwise that extra ingress can hide the preferred path.
- For MED manipulation, if evidence says `source_neighbor_active=false` or `repair_reason=source_neighbor_not_activated`, keep the existing route-map/metric and add the missing IPv4 neighbor activation in address-family on that source border.
- For MED manipulation, if evidence says `repair_reason=missing_outbound_route_map`, do not repair by changing an inbound route-map or by changing only a `set metric` line. The patch MUST include a BGP neighbor attachment line `neighbor <evidenced neighbor_ip> route-map <route-map-name> out` on the same node, and if that route-map is not already defined on the same node, the same patch MUST also add the route-map definition with the evidenced `set_value`.
- For MED manipulation, if evidence says `repair_reason=source_network_missing`, keep the MED policy unchanged and add exactly the provided `missing_network_statement` inside router bgp/address-family on that same source border; do not add a static route that already exists.
- For MED manipulation, if evidence says `repair_reason=source_route_missing` or `source_route_advertisable=false`, keep the MED policy unchanged and add the provided `missing_static_route` and/or `missing_network_statement` on that same source border, based on which evidence field is missing. Insert static routes at a safe top-level anchor such as the provided `recommended_top_level_anchor`; do not rewrite the whole router bgp block.
- For MED manipulation, if evidence says `repair_reason=target_inbound_metric_override`, repair that target ingress inbound route-map to the evidenced `set_value`; the target ingress is overwriting the source MED.
- For MED manipulation, if a candidate has `repair_requires_per_neighbor_route_map=true` or `shared_outbound_route_map`, the same route-map is attached to multiple neighbors that need different MED values. Do not add another sequence to that shared route-map. Create or reuse a separate route-map for the evidenced neighbor, set only the evidenced metric there, and attach that per-neighbor route-map to the evidenced neighbor/direction.
- ip prefix-list, route-map, and ip access-list definitions are top-level blocks (not nested inside router bgp). They are LOCAL to each router: a route-map defined on router A does NOT exist on router B. If you need to attach a route-map on a router that does not already define it, you MUST include BOTH operations in the SAME patch's operations list: (1) an insert_after for the route-map definition block at top-level, and (2) an insert_after for the neighbor route-map attachment inside router bgp. Do NOT split them across separate patches. Simply referencing a route-map name from another router's config will be rejected.
- When repairing a misnested route-map/prefix-list, do not only insert new lines. Use replace_block or delete_line to remove the old misnested block, then insert the corrected global block and keep neighbor attachments under router bgp/address-family.
- If a replace_block moves policy definitions out of address-family, include the enclosing exit-address-family in the search/replacement or insert the global definitions after a known top-level anchor before router bgp, preferably the hostname line. Do not use `insert_after` with `end` or `!\nend`; that inserts the new policy after the end of the config. Never leave route-map or ip prefix-list definitions before a remaining exit-address-family line.
- If a set-attribute issue remains after a previous patch added or changed only a set line, do not repeat that patch shape. Move to the next causal layer: route-map scope, prefix-list scope, attachment location, or the referenced route-map block.
- When a neighbor already has a route-map attachment for the evidenced direction, prefer repairing the referenced route-map/prefix-list structure over adding a second unrelated attachment.
- Do not insert duplicate set community, set metric, set local-preference, or set as-path lines that already exist in the target config.
- neighbor ... route-map attachments must remain inside router bgp or address-family, with BGP-child indentation. Do not place neighbor route-map lines at global top level.
- If a router has no address-family block and you need to add neighbor activate, next-hop-self, or route-reflector-client, create an "address-family ipv4" block with "exit-address-family" and place the commands inside it. Insert the new address-family block after the existing router-bgp neighbor remote-as/update-source lines, not immediately after `router bgp`. When creating a new address-family block on a router that already has BGP neighbors, include `neighbor <ip> activate` for every existing `neighbor <ip> remote-as` line so the patch does not disable existing IPv4 sessions. Commands added at the top level of router bgp without an address-family context may not take effect.
- For target_visibility_diagnosis.fix_chain, neighbor activate, next-hop-self, and route-reflector-client are address-family scoped. Emit them as two-space `neighbor ...` lines inside the same `address-family ipv4` block. Do not put route-reflector-client at router-bgp level. Do not use `insert_after` with a search block that includes `exit-address-family`; anchor on an existing line inside the address-family block or replace the whole address-family block.

Stage:
{stage}

Target nodes:
{target_nodes_json}

Issues:
{issues_json}

Recent rejections in this round:
Treat these as authoritative feedback. Do not repeat the same patch shape.
{recent_rejections_json}

Repair history feedback:
Avoid repeating patch shapes that previously failed in this run.
{repair_memory_json}

Relevant configs:
{configs_json}

Relevant topology:
{topology_json}

Relevant batfish evidence:
{batfish_json}

Syntax and structural evidence:
Treat this as current causal evidence even when the active stage is global. It may explain why a policy patch did not affect Batfish routes.
{syntax_context_json}

Ground truth:
{ground_truth_json}

Read-only neighbor context:
{neighbor_context_json}

Relevant intent context:
{intent_json}

Relevant policy context:
{policy_json}

Exploratory issues:
If this list is non-empty, these problems are outside the system's known repair whitelist.
Use BGP knowledge to attempt a minimal legal fix, but do not invent unsupported facts and do not relax patch constraints.
{exploratory_issues_json}
"""

PATCH_PLANNER_FIELD_SPEC = (
    "target_nodes (list of strings), target_section (string), matched_issue_ids (list of strings), "
    "operations (list of objects with op_type, search, replacement), rationale (string), source_tool (string)"
)
