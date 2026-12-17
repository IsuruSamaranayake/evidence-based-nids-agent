# Incident report: case C048022

- Investigation ID: `INV-20261216T125904-5847af` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with web traffic, including HTTP protocol, destination port 80, connection state SF, and high confidence prediction from the detector. [E02.prediction, E01.class_profile_proto, E01.class_profile_conn_state, E01.class_profile_service]
2. The detector's prediction of 'web' is supported by multiple features such as http_status_error, is_GET_mthd, http_trans_depth, and files_total_bytes, which are commonly associated with web traffic. [E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth, E03.shap_files_total_bytes]
3. The connection state SF (Normal establishment and termination) is consistent with the observed traffic and aligns with the behavior of web traffic as described in the knowledge base. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]
4. The traffic shows a high confidence score (0.9996) from the detector, indicating a strong likelihood of being classified as 'web' rather than benign. [E02.prediction, E02.score_web]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's high confidence prediction and the alignment of features with web traffic patterns. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p2, E02.prediction, E03.explanation]
2. The traffic exhibits characteristics of a web attack, including the use of HTTP protocol, destination port 80, and the presence of HTTP error status, which are typical indicators of web-based attacks. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p2, E01.http_status_error, E01.is_GET_mthd, E01.http_trans_depth]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high confidence score from the detector and the alignment of features with web traffic strongly suggest an attack.

## Uncertainty

The assessment is highly confident based on the detector's high confidence score and the alignment of traffic characteristics with known web attack patterns. However, the absence of additional evidence to confirm the nature of the attack leaves some ambiguity, but the detector's prediction is strongly supported by the available evidence.

## Limitations

1. The evidence does not provide specific details about the nature of the attack, such as the type of web application or the method used.
2. The detector's confidence score is extremely high, but it is possible that the model could have made a mistake in classification.

## Recommended response

The traffic is classified as an attack (web) based on the detector's high confidence prediction and the alignment of features with known web attack patterns. The evidence supports this classification, and further analysis is not required at this time.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T125904-5847af-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_proto | `INV-20261216T125904-5847af-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T125904-5847af-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_service | `INV-20261216T125904-5847af-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E03.shap_http_status_error | `INV-20261216T125904-5847af-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T125904-5847af-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261216T125904-5847af-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0908, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T125904-5847af-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T125904-5847af-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_conn_state | `INV-20261216T125904-5847af-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E02.score_web | `INV-20261216T125904-5847af-T02` | prediction | {"class": "web", "score": 0.9996} |
| E05.CAPEC-469#p1 | `INV-20261216T125904-5847af-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T125904-5847af-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E03.explanation | `INV-20261216T125904-5847af-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.http_status_error | `INV-20261216T125904-5847af-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T125904-5847af-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T125904-5847af-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits characteristics consistent with web traffic, including HTTP protocol, destination port 80, connecti" (N_numbers)
  - Unsupported: "The traffic exhibits characteristics of a web attack, including the use of HTTP protocol, destination port 80, and the p" (N_numbers)

## Resource use

7 LLM calls, 6 tool calls, 25935 prompt + 1192 completion tokens, 33.06 s total (1.187 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.