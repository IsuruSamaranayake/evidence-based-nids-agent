# Incident report: case C090209

- Investigation ID: `INV-20261214T152732-9a48dd` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP with a state 'SF' (established and terminated) and port 8080, which aligns with common benign web traffic patterns (E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E01.class_profile_proto]
2. The connection exhibits an abnormally high packet rate of 24300 packets per second, exceeding the 95th percentile of benign flows (E01.src_pkt_rate, E01.class_profile_proto). [E01.src_pkt_rate]
3. The connection duration is extremely short (0.000358 seconds), below the 5th percentile of benign flows (E01.duration). [E01.duration]
4. The Zeek history flags indicate active bidirectional communication (E01.history_flags), suggesting a rapid, non-persistent interaction typical of a flood attack rather than a benign or probing connection. [E01.history_flags]

## Security interpretation

1. The observed packet rate and connection duration strongly suggest a **Service Exhaustion Flood** targeting port 8080, a common web service port, consistent with MITRE ATT&CK T1499.002 (E03.ATTACK-T1499.002). [E03.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.duration, E01.class_profile_dst_port]
2. The rapid, non-persistent nature of the connection and high packet volume align with **Direct Network Flood** techniques (E03.ATTACK-T1498.001), where adversaries overwhelm network resources. [E03.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.history_flags]

## Alternative explanations

1. While port 8080 and state 'SF' could theoretically indicate a benign web request, the extreme packet rate and duration are inconsistent with typical benign activity (E01.src_pkt_rate, E01.duration).
2. Probe-like activity (e.g., port scanning) would generally involve fewer packets and more varied connection states, but the high packet rate and Zeek history flags suggest active, rapid traffic rather than passive scanning (E01.src_pkt_rate, E01.history_flags).

## Uncertainty

The assessment relies heavily on the extreme packet rate and duration, which are outliers but not definitive alone. Additional context (e.g., response patterns, application-layer inspection) would strengthen the classification. The Zeek history flags support flood behavior but do not rule out other attack vectors entirely.

## Limitations

1. No HTTP method or payload inspection (E01.http_trans_depth, E01.is_GET_mthd, E01.files_total_bytes), limiting ability to confirm attack intent beyond network-level metrics.

## Recommended response

Implement rate-limiting or traffic shaping on port 8080 to mitigate potential service exhaustion. Monitor for sustained high-volume traffic and correlate with application-layer anomalies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T152732-9a48dd-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T152732-9a48dd-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261214T152732-9a48dd-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_proto | `INV-20261214T152732-9a48dd-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.src_pkt_rate | `INV-20261214T152732-9a48dd-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T152732-9a48dd-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E01.history_flags | `INV-20261214T152732-9a48dd-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E03.ATTACK-T1499.002#p1 | `INV-20261214T152732-9a48dd-T03` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.class_profile_dst_port | `INV-20261214T152732-9a48dd-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E03.ATTACK-T1498.001#p1 | `INV-20261214T152732-9a48dd-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP with a state 'SF' (established and terminated) and port 8080, which aligns with common benign we" (N_numbers)

## Resource use

4 LLM calls, 4 tool calls, 10477 prompt + 1302 completion tokens, 30.41 s total (0.032 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.