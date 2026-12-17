# Incident report: case C185737

- Investigation ID: `INV-20261214T232942-03665e` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP (E01.record, E01.benign_share_proto) and port 443 (E01.dst_port, E01.class_profile_dst_port), which are common in benign flows (E01.class_profile_proto, E01.class_profile_dst_port). [E01.record, E01.benign_share_proto, E01.dst_pkts, E01.class_profile_dst_port]
2. The packet ratio (3.333) exceeds the benign 95th percentile (E01.pkt_ratio_dst_src), but other metrics like packet counts, duration, and payload bytes remain within benign ranges (E01.src_pkts, E01.duration, E01.src_bytes). [E01.pkt_ratio_dst_src, E01.src_pkts, E01.duration, E01.src_bytes]

## Security interpretation

1. The high packet ratio (E01.pkt_ratio_dst_src) aligns with potential DoS mechanisms like OS Exhaustion Flood (E04.ATTACK-T1499.001#p1) or Service Exhaustion Flood (E04.ATTACK-T1499.002#p1), but the lack of payload bytes (E01.src_bytes, E01.dst_bytes) and HTTP activity (E01.http_trans_depth) weakens a [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_bytes, E01.dst_bytes, E01.http_trans_depth]
2. The model’s prediction of flood (E02.prediction, E02.score_flood) is supported by features like `bytes_per_dst_pkt` (E03.shap_bytes_per_dst_pkt) and `duration` (E03.shap_duration), but these do not definitively distinguish flood from benign or probe-like traffic (E01.class_profile_probe, E01.class [E04.ATTACK-T1498.001#p1, E05.ZEEK-CONN-STATE-S1#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The connection state `S1` (E05.ZEEK-CONN-STATE-S1#p1) could indicate a benign or benign-like probe (E01.class_profile_probe), as it is rare in benign flows (E01.class_profile_conn_state) but not exclusive to attacks.
2. The benign reference allows for similar packet ratios in benign flows, especially if the service is unspecified (E01.class_profile_service).

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the packet ratio exceeds benign thresholds, other features (e.g., payload bytes, HTTP activity) align with benign or benign-like behavior. The detector’s prediction relies on a single feature (pkt_ratio_dst_src) that overlaps with benign or probe-like traffic. Further investigation is required to confirm or refute the flood hypothesis.

## Limitations

1. Insufficient evidence for a definitive attack classification; model prediction driven by a single feature with overlap in benign flows.
2. Missing evidence for payload content, authentication attempts, or error responses that would strengthen a flood hypothesis.

## Recommended response

Monitor the connection for sustained or escalated traffic patterns. If additional benign-like activity is observed, classify as benign. If malicious intent is suspected (e.g., repeated DoS attempts), escalate for further investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T232942-03665e-T01` | observation | {"record_id": "C185737", "proto": "tcp", "service": "-", "conn_state": "S1", "history": "Sh", "dst_port": 443} |
| E01.benign_share_proto | `INV-20261214T232942-03665e-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.dst_pkts | `INV-20261214T232942-03665e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T232942-03665e-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.pkt_ratio_dst_src | `INV-20261214T232942-03665e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 3.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 97.5, "position": "above benign 95th perce |
| E01.src_pkts | `INV-20261214T232942-03665e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T232942-03665e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 15.49, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 73.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T232942-03665e-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T232942-03665e-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T232942-03665e-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.dst_bytes | `INV-20261214T232942-03665e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261214T232942-03665e-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T232942-03665e-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T232942-03665e-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_proto | `INV-20261214T232942-03665e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T232942-03665e-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T232942-03665e-T01` | class_profile | {"field": "conn_state", "observed": "S1", "share_of_training_flows_by_class": {"benign": 0.0927, "bruteforce": 0.0225, "flood": 0.1048, "probe": 0.0003, "web": 0.0008}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet ratio (E01.pkt_ratio_dst_src) aligns with potential DoS mechanisms like OS Exhaustion Flood (E04.ATTACK-" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15135 prompt + 1469 completion tokens, 35.18 s total (0.45 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.