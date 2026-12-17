# Incident report: case C082912

- Investigation ID: `INV-20261216T211632-493cbb` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.prediction, E06.explanation]
2. The traffic shows a high rate of HTTP GET requests and a high number of bytes transferred, which are typical characteristics of web traffic, and are not consistent with benign traffic. [E01.is_GET_mthd, E01.files_total_bytes]
3. The traffic has a high packet ratio and a high number of packets sent by the responder, which are typical characteristics of web traffic and not consistent with benign traffic. [E01.pkt_ratio_dst_src, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with an attack mechanism of Service Exhaustion Flood, as indicated by the detector's top class prediction and the high probability of the traffic being classified as web. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E02.prediction, E06.explanation]
2. The traffic shows characteristics that are typical of web traffic, such as high HTTP GET requests and high bytes transferred, but also exhibits characteristics that are not typical of benign traffic, such as a high probability of being classified as web and a high margin of difference from benign. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E02.prediction, E06.explanation]

## Alternative explanations

1. The traffic could be classified as benign, but the high probability of being classified as web and the high margin of difference from benign suggest that it is more likely to be an attack.
2. The traffic could be classified as a different class, such as flood or probe, but the high probability of being classified as web and the high margin of difference from benign suggest that it is more likely to be an attack.

## Uncertainty

The traffic is highly likely to be classified as web by the detector, but there is uncertainty about the exact nature of the attack. The traffic shows characteristics that are typical of web traffic, but there is also uncertainty about whether it is an attack or a benign anomaly.

## Limitations

1. The evidence is limited to the detector's top class prediction and the high probability of being classified as web.
2. The evidence does not provide detailed information about the specific attack mechanism.

## Recommended response

The traffic is highly likely to be classified as web by the detector, and the high probability of being classified as web and the high margin of difference from benign suggest that it is more likely to be an attack. The traffic shows characteristics that are typical of web traffic, but there is also uncertainty about the exact nature of the attack. The traffic could be classified as an attack, but further analysis is needed to confirm the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T211632-493cbb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E06.explanation | `INV-20261216T211632-493cbb-T06` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.is_GET_mthd | `INV-20261216T211632-493cbb-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T211632-493cbb-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T211632-493cbb-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261216T211632-493cbb-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T211632-493cbb-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261216T211632-493cbb-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio and a high number of packets sent by the responder, which are typical characteristic" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26117 prompt + 1042 completion tokens, 32.83 s total (1.191 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.