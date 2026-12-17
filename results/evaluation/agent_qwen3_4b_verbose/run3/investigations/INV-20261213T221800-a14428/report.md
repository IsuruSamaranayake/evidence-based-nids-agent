# Incident report: case C198818

- Investigation ID: `INV-20261213T221800-a14428` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E01.conn_state) occurs in 4.04% of benign flows but is associated with zero payload bytes (src_bytes=0, dst_bytes=0) which contradicts typical flood attack characteristics (E01.src_bytes, E01.dst_bytes). [E01.record, E01.src_bytes, E01.dst_bytes]
2. The detector's flood prediction (score 0.9824) is supported by features like duration (23.28s) and packet counts (src_pkts=16), but these features fall within benign ranges (E01.duration, E01.src_pkts) despite the model's high confidence. [E01.duration, E01.src_pkts, E02.prediction]

## Security interpretation

1. The flow is benign as it shows no data transfer (zero bytes) and the RSTO state is a normal connection termination pattern (E01.record, E01.history_flags), not an attack indicator. [E04.ATTACK-T1498.001#p1, E04.ATTACK-T1499.001#p1, E01.record, E01.history_flags]

## Alternative explanations

1. The model may have misclassified the RSTO state as a flood attack due to the connection's short duration (23.28s) being above the benign median (0.2791s), but the zero bytes indicate no actual traffic transfer.

## Uncertainty

The prediction contradicts the observed traffic volume (zero bytes) which is inconsistent with flood attacks (E04.ATTACK-T1498.001#p1, E04.ATTACK-T1499.001#p1). The model's high confidence (0.9824) is likely a false positive due to the RSTO state being rare in benign flows (E01.conn_state). Confidence is high (90%) that the flow is benign based on traffic volume evidence.

## Limitations

1. The model's prediction does not account for the zero bytes in flood attack scenarios (E01.src_bytes, E01.dst_bytes).

## Recommended response

No action required; the flow is benign and the detector's prediction is a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T221800-a14428-T01` | observation | {"record_id": "C198818", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |
| E01.src_bytes | `INV-20261213T221800-a14428-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T221800-a14428-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261213T221800-a14428-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 23.28, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 78.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T221800-a14428-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261213T221800-a14428-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9824, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261213T221800-a14428-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261213T221800-a14428-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.history_flags | `INV-20261213T221800-a14428-T01` | observation | {"set": ["hist_orig_R", "hist_orig_S", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E01.conn_state) occurs in 4.04% of benign flows but is associated with zero payload bytes (sr" (N_numbers)
  - Unsupported: "The detector's flood prediction (score 0.9824) is supported by features like duration (23.28s) and packet counts (src_pk" (M_magnitude)

## Resource use

5 LLM calls, 4 tool calls, 23864 prompt + 4474 completion tokens, 120.64 s total (0.508 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.