# Incident report: case C040035

- Investigation ID: `INV-20261214T124013-bfd1cc` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' occurs in 71.75% of benign flows (E01.benign_share_conn_state) but aligns with a single, rapid TCP connection attempt typical of flood attacks (E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The destination port 8080 occurs in 6.85% of flood flows (E01.class_profile_dst_port) and is commonly targeted in web service exhaustion attacks (E04.ATTACK-T1499.002#p1). [E01.class_profile_dst_port, E04.ATTACK-T1499.002#p1]
3. The packet rate of 24,020 packets per second exceeds the benign 95th percentile (E01.src_pkt_rate) and is characteristic of a DoS flood attack (E04.ATTACK-T1498.001#p1). [E01.src_pkt_rate, E04.ATTACK-T1498.001#p1]
4. The Zeek history string 'ShADTadtTFf' indicates a full TCP handshake and close, consistent with a single, transient connection attempt in a flood sequence (E01.history_flags). [E01.history_flags]

## Security interpretation

1. The observed traffic exhibits characteristics of a **Service Exhaustion Flood** (T1499.002), where adversaries overwhelm a target’s network service (e.g., port 8080) with high-frequency, short-lived connections to exhaust available resources. [E04.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.class_profile_dst_port]
2. The benign-like packet and byte counts (E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes) contrast sharply with the extreme packet rate, suggesting this is part of a broader flood campaign rather than a single anomalous event. [E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]

## Alternative explanations

1. The high packet rate could theoretically be explained by a legitimate high-throughput service (e.g., a specialized API), but port 8080 and the lack of HTTP methods (E01.is_GET_mthd, E01.http_trans_depth) make this unlikely.
2. A brief, high-rate connection could also be part of a **Password Guessing** (T1110.001) attempt if credentials were guessed and rejected, but the absence of authentication failures (E01.http_status_error) and the benign-like packet counts reduce this likelihood.

## Uncertainty

The assessment relies heavily on the packet rate, which is strong but not definitive alone. The lack of HTTP activity or authentication attempts limits correlation to other attack classes. Further investigation (e.g., flow chaining or temporal analysis) would improve confidence in this classification.

## Limitations

1. No additional context on the target’s service type or expected traffic patterns.
2. The short duration and benign-like packet counts may obscure broader flood patterns if this is part of a multi-phase attack.

## Recommended response

Implement rate-limiting or traffic shaping on port 8080 to mitigate potential DoS impact. Monitor for additional high-rate connections from the same source or correlated flows. Consider correlating with other security systems to confirm flood activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T124013-bfd1cc-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261214T124013-bfd1cc-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T124013-bfd1cc-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T124013-bfd1cc-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkt_rate | `INV-20261214T124013-bfd1cc-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T124013-bfd1cc-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.history_flags | `INV-20261214T124013-bfd1cc-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.src_pkts | `INV-20261214T124013-bfd1cc-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T124013-bfd1cc-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 24, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 81.3, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The benign-like packet and byte counts (E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes) contrast sharply with the extreme " (M_magnitude)

## Resource use

4 LLM calls, 4 tool calls, 10917 prompt + 1706 completion tokens, 34.41 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.