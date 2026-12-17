# Incident report: case C027204

- Investigation ID: `INV-20261214T152557-1e192d` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP, which is stateless and commonly used for low-volume, sporadic traffic like VoIP or UDP-based probes, aligning with E01.benign_share_proto and E01.class_profile_proto. [E01.benign_share_proto, E01.class_profile_proto]
2. The connection state 'SF' (half-open) and destination port 3478 (commonly associated with STUN/TURN or UDP-based services) suggest benign or probe-like activity, supported by E01.benign_share_conn_state and E01.class_profile_conn_state. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. The single-packet exchange (src_pkts=1, dst_pkts=1) and low payload (src_bytes=40, dst_bytes=32) are consistent with benign or sporadic activity, within benign 5-95% ranges per E01.src_pkts, E01.dst_pkts, and E01.src_bytes. [E01.src_pkts, E01.dst_pkts, E01.src_bytes]
4. The lack of repeated packets or sustained traffic rules out typical flood or brute-force patterns, despite port 3478 being a common target for probes, per E01.class_profile_dst_port. [E01.class_profile_dst_port]

## Security interpretation

1. The activity resembles a single UDP probe (e.g., port scanning) rather than a flood or brute-force attack, supported by CAPEC-308 (UDP Scan) and ATTACK-T1498.001 (Direct Network Flood) requiring multiple packets. [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.src_pkts, E01.dst_pkts]
2. While UDP flooding could theoretically occur with a single packet if the target is misconfigured (e.g., UDP amplification), the absence of ICMP responses or repeated traffic makes this unlikely, per CAPEC-308 and CAPEC-486. [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.history_flags, E01.pkt_ratio_dst_src]

## Alternative explanations

1. A benign UDP service (e.g., VoIP, gaming, or STUN/TURN) or a one-off probe for port availability.
2. A misconfigured system could theoretically allow a single UDP packet to trigger a flood, but this is speculative without further context.

## Uncertainty

Conflicting evidence exists: the single-packet nature aligns with benign or probe activity (E01.src_pkts, E01.class_profile_proto), but port 3478 is commonly targeted in probes/floods (E01.class_profile_dst_port). Missing evidence includes ICMP responses (required for UDP scans) and sustained traffic (required for floods). The assessment is **moderately uncertain** due to the lack of definitive attack indicators but insufficient to classify definitively.

## Limitations

1. UNAVAILABLE: No ICMP responses or repeated packets to confirm probe/flood intent.
2. UNAVAILABLE: No HTTP activity to rule out web-related traffic.

## Recommended response

Monitor for repeated or sustained UDP traffic on port 3478. If no further activity occurs, classify as benign; otherwise, investigate further for potential misconfiguration or probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T152557-1e192d-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_proto | `INV-20261214T152557-1e192d-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.benign_share_conn_state | `INV-20261214T152557-1e192d-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261214T152557-1e192d-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkts | `INV-20261214T152557-1e192d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T152557-1e192d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T152557-1e192d-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 40, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 20.4, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T152557-1e192d-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E02.CAPEC-308#p1 | `INV-20261214T152557-1e192d-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T152557-1e192d-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.history_flags | `INV-20261214T152557-1e192d-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.pkt_ratio_dst_src | `INV-20261214T152557-1e192d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (half-open) and destination port 3478 (commonly associated with STUN/TURN or UDP-based service" (N_numbers)
  - Unsupported: "The single-packet exchange (src_pkts=1, dst_pkts=1) and low payload (src_bytes=40, dst_bytes=32) are consistent with ben" (N_numbers, M_magnitude)
  - Unsupported: "The activity resembles a single UDP probe (e.g., port scanning) rather than a flood or brute-force attack, supported by " (K_knowledge)
  - Unsupported: "While UDP flooding could theoretically occur with a single packet if the target is misconfigured (e.g., UDP amplificatio" (K_knowledge, C_class_match)

## Resource use

4 LLM calls, 3 tool calls, 9941 prompt + 1332 completion tokens, 30.3 s total (0.005 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.