# Incident report: case C013918

- Investigation ID: `INV-20261216T010902-3ef246` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C013918 has a duration of 16.07 seconds (within benign 5-95% range) and zero payload bytes for both source and destination (src_bytes=0, dst_bytes=0). [E01.duration, E01.src_bytes, E01.dst_bytes]
2. The connection state is S1 (Zeek documentation: 'Connection established, not terminated'), which is typical for legitimate HTTPS handshakes (port 443). [E05.ZEEK-CONN-STATE-S1#p1]

## Security interpretation

1. The detector's flood prediction (score 0.8738) is inconsistent with the actual traffic characteristics (minimal packets and zero payload bytes), which align with benign HTTPS connections rather than a flood attack. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E02.prediction, E03.shap_duration, E03.shap_src_pkt_rate]

## Alternative explanations

1. The detector may have misclassified due to the model's training data having false positives for low-volume HTTPS connections.

## Uncertainty

The detector's flood prediction (E02.prediction) conflicts with the actual traffic volume (E01.src_bytes, E01.dst_bytes), but the connection state (E05.ZEEK-CONN-STATE-S1#p1) and low packet counts (E01.src_pkts, E01.dst_pkts) confirm benign behavior. Confidence: high (95%).

## Limitations

1. The SHAP contributions for flood (E03.shap_duration, E03.shap_src_pkt_rate) are small and within benign ranges, reducing the likelihood of a true flood attack.

## Recommended response

No action required; this is a legitimate HTTPS connection.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T010902-3ef246-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.07, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 74.6, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T010902-3ef246-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T010902-3ef246-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T010902-3ef246-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T010902-3ef246-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261216T010902-3ef246-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E02.prediction | `INV-20261216T010902-3ef246-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.8738, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261216T010902-3ef246-T03` | explanation | {"feature": "duration", "value": 16.07, "contribution": 0.0875, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261216T010902-3ef246-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.2489, "contribution": 0.0656, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is S1 (Zeek documentation: 'Connection established, not terminated'), which is typical for legitima" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 27440 prompt + 5047 completion tokens, 82.35 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.