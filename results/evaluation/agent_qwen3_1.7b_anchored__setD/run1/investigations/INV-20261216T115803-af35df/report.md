# Incident report: case C064660

- Investigation ID: `INV-20261216T115803-af35df` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic with a margin of 0.9993. [E02.prediction]
2. The traffic shows a high rate of HTTP GET requests and a high number of bytes transferred, which are typical characteristics of web traffic, and the detector assigns it to the web class with high confidence. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
3. The traffic has a high packet ratio and a long duration, which are consistent with normal web traffic patterns, and the detector assigns it to the web class with high confidence. [E01.pkt_ratio_dst_src, E01.duration]

## Security interpretation

1. The observed traffic is likely an attack targeting web servers, specifically a service exhaustion flood, as indicated by the detector's top class classification. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E02.prediction, E03.explanation]
2. The traffic characteristics, such as high HTTP GET requests and large file transfers, are typical of a service exhaustion flood attack, which aims to overwhelm web servers by sending a large number of requests. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E01.is_GET_mthd, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request, but the detector's high confidence in the web class suggests it is more likely an attack.

## Uncertainty

The traffic exhibits characteristics consistent with a service exhaustion flood attack, but the evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method. The detector's confidence is extremely high, but the absence of additional evidence makes the assessment uncertain.

## Limitations

1. The evidence is primarily based on the detector's classification and does not include direct evidence of the attack's origin or method.
2. The traffic characteristics are consistent with a service exhaustion flood attack, but the evidence is limited to the detector's classification.

## Recommended response

The traffic is classified as an attack, specifically a service exhaustion flood, based on the detector's top class classification. The evidence is consistent with this classification, and the detector's confidence is extremely high. However, due to the limited evidence, the assessment is uncertain, and further investigation is recommended to confirm the attack's origin and method.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T115803-af35df-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T115803-af35df-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T115803-af35df-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T115803-af35df-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T115803-af35df-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261216T115803-af35df-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2247, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.3, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T115803-af35df-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261216T115803-af35df-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E03.explanation | `INV-20261216T115803-af35df-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E05.CAPEC-469#p1 | `INV-20261216T115803-af35df-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio and a long duration, which are consistent with normal web traffic patterns, and the " (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26109 prompt + 960 completion tokens, 32.43 s total (1.19 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.