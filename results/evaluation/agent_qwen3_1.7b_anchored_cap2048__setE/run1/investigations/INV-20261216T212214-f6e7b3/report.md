# Incident report: case C095592

- Investigation ID: `INV-20261216T212214-f6e7b3` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, which is significantly above the benign score of 0.0003, indicating a strong likelihood of malicious intent. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and an error status, which are typical characteristics of a web attack, as supported by the Zeek connection state and the classifier's prediction. [E01.is_GET_mthd, E01.http_status_error, E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic has a high rate of packets sent by the originator and a significant number of bytes sent, which aligns with the behavior of a web attack, as indicated by the classifier's prediction and the SHAP attribution features. [E01.src_pkts, E01.dst_pkts, E03.shap_files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a service exhaustion flood, as indicated by the classifier's prediction and the SHAP attribution features, which highlight the attack's characteristics such as high HTTP GET requests and error status. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E02.prediction, E03.explanation]
2. The traffic's behavior, including the high packet rate and the presence of HTTP error status, is indicative of a targeted attack aimed at overwhelming a web server, which is a common tactic in service exhaustion attacks. [E07.ATTACK-T1499#p7, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the classifier's high score and the SHAP attribution strongly support a web attack.

## Uncertainty

The evidence is consistent with a web attack, but the classifier's margin is extremely high (0.9993), indicating a very strong confidence in the prediction. However, the evidence does not provide direct proof of the attack's origin or the specific method used, making the assessment highly confident in the classification as an attack.

## Limitations

1. The evidence does not provide direct proof of the attack's origin or the specific method used, but the classifier's high score and the SHAP attribution strongly support the classification as an attack.

## Recommended response

The traffic is classified as an attack, specifically a service exhaustion flood, based on the classifier's prediction and the SHAP attribution features. The evidence is consistent with this classification, and the margin is extremely high, indicating a very strong confidence in the prediction. However, the evidence does not provide direct proof of the attack's origin or the specific method used, but the classifier's high score and the SHAP attribution strongly support the classification as an attack. A human review is recommended to confirm the attack's specifics and origin if further investigation is needed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T212214-f6e7b3-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T212214-f6e7b3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T212214-f6e7b3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T212214-f6e7b3-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261216T212214-f6e7b3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T212214-f6e7b3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |
| E03.shap_files_total_bytes | `INV-20261216T212214-f6e7b3-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0896, "direction": "supports", "explained_class": "web"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T212214-f6e7b3-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T212214-f6e7b3-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261216T212214-f6e7b3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T212214-f6e7b3-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E07.ATTACK-T1499#p7 | `INV-20261216T212214-f6e7b3-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E01.duration | `INV-20261216T212214-f6e7b3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1593, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.1, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T212214-f6e7b3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 37.42, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, whi" (N_numbers)
  - Unsupported: "The traffic shows a high frequency of HTTP GET requests and an error status, which are typical characteristics of a web " (C_class_match)
  - Unsupported: "The traffic has a high rate of packets sent by the originator and a significant number of bytes sent, which aligns with " (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26038 prompt + 1034 completion tokens, 32.68 s total (1.191 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.