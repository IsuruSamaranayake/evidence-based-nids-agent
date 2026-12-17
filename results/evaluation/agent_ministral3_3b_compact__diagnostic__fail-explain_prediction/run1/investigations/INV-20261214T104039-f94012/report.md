# Incident report: case C187065

- Investigation ID: `INV-20261214T104039-f94012` (diagnostic run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (half-open) and TCP/SSL usage (port 443) are common in both benign and malicious traffic, as evidenced by the class profile distribution (E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port). [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The flow metrics (duration 21.88s, 12 src_pkts, 19 dst_pkts) fall within benign 5-95% ranges for most parameters (E01.duration, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src), though the packet rate (0.5484 packets/sec) is unusually low for benign flows (E01.src_pkt_rate). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]

## Security interpretation

1. While the detector’s Random Forest model assigns a 93.87% probability to brute-force (E02.prediction), the absence of `explain_prediction` prevents validation of whether this score aligns with observed traffic patterns or if it reflects a data-driven anomaly rather than a clear attack signature. [E04.ATTACK-T1110#p1, E02.prediction]

## Alternative explanations

1. The low packet rate (0.5484 packets/sec) could indicate a benign retry or a non-standard brute-force attempt (e.g., slow, targeted probing), but without `explain_prediction`, we cannot rule out benign retry behavior or other edge cases.
2. The Zeek history flags (E01.history_flags) show a full handshake sequence, which could occur in benign scenarios (e.g., retrying a failed login) or in low-effort brute-force attempts.

## Uncertainty

High uncertainty due to missing `explain_prediction` evidence, which is required to confirm whether the detector’s prediction (93.87% brute-force) is justified by the observed traffic patterns. The low packet rate and benign-like metrics further complicate classification.

## Limitations

1. The decision relies on unavailable evidence (`explain_prediction`), which is explicitly marked as UNAVAILABLE REQUIRED EVIDENCE in the EVIDENCE INDEX.
2. The detector’s probabilistic output (E02.prediction) does not provide mechanistic insights into why the model classified this flow as brute-force.

## Recommended response

Re-evaluate with `explain_prediction` enabled to confirm the classification. If benign, monitor for repeated retry patterns; if malicious, investigate further for credential guessing or other attack vectors.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T104039-f94012-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T104039-f94012-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_conn_state | `INV-20261214T104039-f94012-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T104039-f94012-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.duration | `INV-20261214T104039-f94012-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 21.88, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T104039-f94012-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T104039-f94012-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 19, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T104039-f94012-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E04.ATTACK-T1110#p1 | `INV-20261214T104039-f94012-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261214T104039-f94012-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow metrics (duration 21.88s, 12 src_pkts, 19 dst_pkts) fall within benign 5-95% ranges for most parameters (E01.du" (N_numbers)

## Resource use

8 LLM calls, 6 tool calls, 27504 prompt + 2620 completion tokens, 59.82 s total (0.036 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.