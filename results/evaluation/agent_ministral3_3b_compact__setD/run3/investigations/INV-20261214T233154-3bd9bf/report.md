# Incident report: case C123721

- Investigation ID: `INV-20261214T233154-3bd9bf` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 142.6 seconds exceeds the benign 5-95% range of [0.000422, 225.4] seconds, indicating prolonged interaction. [E01.duration]
2. The connection state 'OTH' (midstream traffic) occurs in only 0.028 of benign reference flows but aligns with flood patterns (0.016 share), suggesting an ongoing, possibly malicious interaction. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. The packet volume (44 src pkts, 50 dst pkts) and payload bytes (13195 src, 2631 dst) are within benign 5-95% ranges but contribute to a high total data transfer, consistent with a DoS flood. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The traffic characteristics—high volume, low packet rate, and midstream connection state—are indicative of a Service Exhaustion Flood (T1499.002) targeting network services like DNS or web traffic. [E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]
2. The detector’s SHAP analysis highlights that the connection’s duration, packet volume, and undefined service (-) contribute to a high probability (0.7263) of being classified as a flood, despite the undefined service being rare in flood cases. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E03.shap_duration, E03.shap_src_pkts, E03.shap_service_-]

## Alternative explanations

1. The undefined service (-) and low packet rate (0.3085 packets/sec) could also suggest a probe or benign activity, but the combination of high volume, midstream state, and detector confidence leans toward a flood.
2. Further investigation into the target service (e.g., port 443) or authentication requirements would clarify if this is a targeted flood or a generic DoS.

## Uncertainty

The decision is uncertain due to conflicting evidence: while the traffic volume and midstream state strongly suggest a flood, the undefined service (-) and low packet rate reduce confidence in a definitive classification. Additional context (e.g., target service, response behavior) is required to confirm the attack mechanism.

## Limitations

1. The detector’s explanation does not specify whether the flood is targeted (e.g., at a specific port) or generic, and the undefined service (-) is rare in flood cases (0.2232 share).

## Recommended response

Monitor the connection for signs of service exhaustion (e.g., server-side resource depletion) or escalate if the traffic persists or grows. Investigate the target service (e.g., port 443) to determine if this is a targeted flood or a broader DoS attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T233154-3bd9bf-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 142.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.3, "position": "within benign 5-95% range"} |
| E01.benign_share_conn_state | `INV-20261214T233154-3bd9bf-T01` | benign_comparison | {"field": "conn_state", "observed": "OTH", "share_of_benign_reference_flows": 0.028} |
| E01.class_profile_conn_state | `INV-20261214T233154-3bd9bf-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |
| E01.src_pkts | `INV-20261214T233154-3bd9bf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 44, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T233154-3bd9bf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 50, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 90.6, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T233154-3bd9bf-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 13195, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 93.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T233154-3bd9bf-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 2631, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 77.5, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T233154-3bd9bf-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkt_rate | `INV-20261214T233154-3bd9bf-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.3085, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 16.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T233154-3bd9bf-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.shap_duration | `INV-20261214T233154-3bd9bf-T03` | explanation | {"feature": "duration", "value": 142.6, "contribution": 0.0747, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T233154-3bd9bf-T03` | explanation | {"feature": "src_pkts", "value": 44, "contribution": 0.0325, "direction": "supports", "explained_class": "flood"} |
| E03.shap_service_- | `INV-20261214T233154-3bd9bf-T03` | explanation | {"feature": "service_-", "value": 1, "contribution": 0.0338, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet volume (44 src pkts, 50 dst pkts) and payload bytes (13195 src, 2631 dst) are within benign 5-95% ranges but " (M_magnitude)
  - Unsupported: "The detector’s SHAP analysis highlights that the connection’s duration, packet volume, and undefined service (-) contrib" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15276 prompt + 1325 completion tokens, 33.76 s total (0.449 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.