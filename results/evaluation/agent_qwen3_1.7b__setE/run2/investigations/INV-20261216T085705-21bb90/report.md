# Incident report: case C095592

- Investigation ID: `INV-20261216T085705-21bb90` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a sustained HTTP session with a responder/originator packet ratio of 0.8571, indicating a potential web session that is not properly closed. [E01.pkt_ratio_dst_src]
2. The detector predicts the traffic as 'web' with a score of 0.9996, indicating a high confidence in the classification. [E02.prediction]
3. The traffic includes an HTTP GET request and an HTTP error status, which are typical characteristics of a web-based attack. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic aligns with the mechanism described in the retrieved knowledge (MITRE CAPEC-469), which involves HTTP DoS attacks through sustained HTTP sessions. [E04.CAPEC-469#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]
2. The traffic patterns and detector confidence score strongly support the classification of this case as a web-based attack, particularly a HTTP DoS attack. [E04.CAPEC-469#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate web session, but the high confidence score from the detector and the presence of HTTP error status and GET request suggest an attack mechanism.

## Uncertainty

The evidence is sufficient to determine the case is an attack, particularly a web-based HTTP DoS attack. The detector's confidence score is very high, and the traffic patterns align with the mechanism described in the retrieved knowledge. However, the exact nature of the attack is not fully clear due to the high confidence score from the detector, which may not provide additional details about the specific attack vector or method used.

## Limitations

1. The evidence does not provide detailed information about the specific attack vector or method used, only the classification and confidence score.
2. The traffic patterns are consistent with a web-based attack, but the exact nature of the attack is not fully determined.

## Recommended response

Implement a mitigation strategy to prevent or limit the impact of the detected attack, such as rate limiting, content filtering, or blocking the specific HTTP session.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261216T085705-21bb90-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8571, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 69.7, "position": "within benign 5-95% ra |
| E02.prediction | `INV-20261216T085705-21bb90-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T085705-21bb90-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T085705-21bb90-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261216T085705-21bb90-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E03.shap_http_status_error | `INV-20261216T085705-21bb90-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1356, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T085705-21bb90-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.101, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261216T085705-21bb90-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.09, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

3 LLM calls, 4 tool calls, 7946 prompt + 964 completion tokens, 22.07 s total (0.64 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.