# Incident report: case C096842

- Investigation ID: `INV-20261214T101800-7a85c3` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits UDP traffic with a destination port of 3478, which aligns with STUN/ICE protocols commonly used in benign VoIP and real-time communication applications (E01.class_profile_dst_port). [E01.class_profile_dst_port]
2. The connection state 'SF' (half-open) occurs in 71.75% of benign flows and 99.46% of probe flows, but only 7.45% of flood flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
3. Low packet counts (2 packets each direction) and minimal payload bytes (80 src, 64 dst) suggest a low-effort or benign interaction rather than a large-scale attack (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
4. The absence of HTTP activity (no GET methods or file transfers) excludes web-based attack patterns (E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes). [E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The flow’s UDP nature and destination port 3478 are consistent with benign VoIP/real-time communication but could also indicate a low-effort probe for open UDP ports (E01.class_profile_proto, E02.CAPEC-308#p1). [E02.CAPEC-308#p1, E01.class_profile_proto]
2. The lack of ICMP responses (no port-unreachable messages) and the benign profile for port 3478 make a direct UDP scan unlikely to be malicious (E01.pkt_ratio_dst_src, E01.class_profile_dst_port). [E02.CAPEC-308#p2, E01.pkt_ratio_dst_src, E01.class_profile_dst_port]

## Alternative explanations

1. The flow could represent a benign UDP-based application (e.g., VoIP) or a low-effort probe for open UDP ports, but insufficient data excludes definitive classification.
2. The lack of sustained traffic or ICMP responses makes flooding or DoS attacks improbable (E01.duration, E01.src_pkt_rate, E03.CAPEC-486#p1).

## Uncertainty

The evidence is ambiguous due to conflicting benign and probe profiles for UDP traffic with port 3478 and low packet counts. Missing ICMP responses and no HTTP activity further reduce confidence in an attack classification. A human review is required to resolve ambiguity.

## Limitations

1. UNAVAILABLE: No ICMP responses or port-unreachable messages to confirm port status (required for CAPEC-308).
2. UNAVAILABLE: No sustained or high-volume traffic to confirm flooding (required for CAPEC-486).

## Recommended response

Monitor the flow for additional traffic patterns or confirm with a human analyst to rule out benign activity or probe behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T101800-7a85c3-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.class_profile_conn_state | `INV-20261214T101800-7a85c3-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkts | `INV-20261214T101800-7a85c3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T101800-7a85c3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T101800-7a85c3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T101800-7a85c3-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261214T101800-7a85c3-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T101800-7a85c3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T101800-7a85c3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T101800-7a85c3-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |
| E02.CAPEC-308#p1 | `INV-20261214T101800-7a85c3-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E01.class_profile_proto | `INV-20261214T101800-7a85c3-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E02.CAPEC-308#p2 | `INV-20261214T101800-7a85c3-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.pkt_ratio_dst_src | `INV-20261214T101800-7a85c3-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow’s UDP nature and destination port 3478 are consistent with benign VoIP/real-time communication but could also i" (N_numbers)

## Resource use

4 LLM calls, 3 tool calls, 9928 prompt + 1253 completion tokens, 29.74 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.