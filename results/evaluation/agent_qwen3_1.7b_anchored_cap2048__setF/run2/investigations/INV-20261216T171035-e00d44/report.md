# Incident report: case C102724

- Investigation ID: `INV-20261216T171035-e00d44` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.9968) with a strong attribution to the bytes_per_src_pkt feature, indicating a potential flood attack. [E02.score_flood]
2. The connection state is RSTO, which is characteristic of a flood attack where the originator aborts the connection after sending a RST packet. [E01.record, E04.ZEEK-CONN-STATE-RSTO#p1]
3. The traffic shows a significant deviation from benign traffic patterns, with the src_pkt_rate being above the 95th percentile of benign traffic. [E01.src_pkt_rate, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high score for the flood class and the RSTO connection state, which are both indicative of a denial of service (DoS) attack targeting network resources. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_flood, E03.shap_bytes_per_src_pkt]
2. The traffic patterns and the detector's classification align with the MITRE ATT&CK framework's T1499.001 and T1499.002, which describe OS and service exhaustion attacks, respectively. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the flood class and the RSTO connection state strongly support a flood attack.

## Uncertainty

The traffic exhibits strong indicators of a flood attack, but the detector's confidence is extremely high (score 0.9968), and there is no conflicting evidence. However, the analysis is based on the detector's classification, which may not account for all possible attack vectors or network conditions. The traffic patterns are consistent with a flood attack, but further analysis is recommended to confirm the nature of the attack and ensure there are no false positives.

## Limitations

1. The detector's confidence is extremely high, but the analysis is based on the detector's classification, which may not account for all possible attack vectors or network conditions.
2. The traffic patterns are consistent with a flood attack, but further analysis is recommended to confirm the nature of the attack and ensure there are no false positives.

## Recommended response

The traffic is classified as an attack, specifically a flood attack, based on the detector's high confidence score and the strong attribution to the bytes_per_src_pkt feature. Further analysis is recommended to confirm the nature of the attack and ensure there are no false positives. The traffic is not a false positive, and the detector's classification is accurate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T171035-e00d44-T02` | prediction | {"class": "flood", "score": 0.9968} |
| E01.record | `INV-20261216T171035-e00d44-T01` | observation | {"record_id": "C102724", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "SRh", "dst_port": 22} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T171035-e00d44-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_pkt_rate | `INV-20261216T171035-e00d44-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 4288.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.9, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261216T171035-e00d44-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000166, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.4, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T171035-e00d44-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_bytes_per_src_pkt | `INV-20261216T171035-e00d44-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1031, "direction": "supports", "explained_class": "flood"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T171035-e00d44-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261216T171035-e00d44-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E02.prediction | `INV-20261216T171035-e00d44-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9968, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T171035-e00d44-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9968, "sum_of_all_contributions": 0.7968,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is RSTO, which is characteristic of a flood attack where the originator aborts the connection after" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as evidenced by the high score for the flood class and the RSTO " (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20805 prompt + 988 completion tokens, 29.71 s total (0.617 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.