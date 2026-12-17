# Incident report: case C218192

- Investigation ID: `INV-20261215T205125-2f373b` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator terminated the connection with a RST packet, which is a normal termination behavior for TCP connections. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The detector predicts flood with 96% confidence (E02.prediction), but the observed traffic has minimal payload (0 bytes) and low packet counts (10 each direction) that are within benign ranges (E01.src_bytes, E01.dst_bytes, E01.src_pkts, E01.dst_pkts). [E02.prediction, E01.src_bytes, E01.dst_bytes, E01.src_pkts]

## Security interpretation

1. The connection state RSTO is associated with flood attacks in the model (E01.class_profile_conn_state), but the minimal traffic volume contradicts typical flood attack characteristics (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The RSTO connection state may represent a legitimate TCP reset (e.g., a failed handshake or application-level termination) rather than an attack.
2. The model's flood prediction could be influenced by the low traffic volume and long duration, which are atypical for traditional flood attacks but may indicate a specific type of DoS (e.g., slow flood).

## Uncertainty

The model's high confidence (96%) conflicts with the observed low traffic volume, which is typical for benign connections. The connection state RSTO is rare in benign flows (0.0404 share) but the minimal traffic suggests a legitimate reset rather than an attack. The evidence does not confirm the attack mechanism (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1) due to the absence of high traffic volume. Confidence: low (70%).

## Limitations

1. The model's flood prediction may be misaligned with the actual traffic characteristics (low bytes and packets).
2. The connection state RSTO is not inherently malicious but requires context to determine if it's part of an attack.

## Recommended response

Monitor for additional traffic patterns and validate the connection state with application-layer context before classifying as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T205125-2f373b-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.prediction | `INV-20261215T205125-2f373b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9605, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_bytes | `INV-20261215T205125-2f373b-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T205125-2f373b-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261215T205125-2f373b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 10, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 57.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T205125-2f373b-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T205125-2f373b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.class_profile_conn_state | `INV-20261215T205125-2f373b-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 96% confidence (E02.prediction), but the observed traffic has minimal payload (0 bytes)" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 20906 prompt + 4150 completion tokens, 84.55 s total (0.449 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.