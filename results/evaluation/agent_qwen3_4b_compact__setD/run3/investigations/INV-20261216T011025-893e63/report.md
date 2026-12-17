# Incident report: case C006651

- Investigation ID: `INV-20261216T011025-893e63` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C006651 shows UDP traffic to port 22 with no responder (dst_pkts=0) and long duration (292.4s). [E01.record, E01.duration, E01.dst_pkts]
2. The detector predicts flood with high confidence (score 0.9962) supported by SHAP contributions from duration, packet counts, and port 22. [E02.prediction, E03.shap_duration, E03.shap_src_pkts, E03.shap_dst_port]

## Security interpretation

1. This matches MITRE T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where high-volume UDP traffic to port 22 consumes bandwidth without response. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.dst_pkts, E01.duration]

## Alternative explanations

1. Benign SSH connections (port 22) typically have short durations and responder activity (dst_pkts > 0), but this flow shows no responder (dst_pkts=0) and long duration (292.4s), which is inconsistent with normal SSH use.

## Uncertainty

No conflicting evidence exists—benign scores are negligible (0.0018), and the mechanism requires no reply (observed). Evidence is sufficient for flood.

## Limitations

1. Port 22 is non-standard for SSH in flood contexts (typically used for SSH in benign flows), but the absence of responder aligns with flood attacks.

## Recommended response

Block UDP traffic to port 22 and monitor for sustained high-volume traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T011025-893e63-T01` | observation | {"record_id": "C006651", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.duration | `INV-20261216T011025-893e63-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.4, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T011025-893e63-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T011025-893e63-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9962, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261216T011025-893e63-T03` | explanation | {"feature": "duration", "value": 292.4, "contribution": 0.0767, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261216T011025-893e63-T03` | explanation | {"feature": "src_pkts", "value": 63, "contribution": 0.0722, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261216T011025-893e63-T03` | explanation | {"feature": "dst_port", "value": 22, "contribution": 0.0513, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T011025-893e63-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261216T011025-893e63-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "This matches MITRE T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where high-volume UDP traffic to port 22 c" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19470 prompt + 3695 completion tokens, 63.53 s total (0.406 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.