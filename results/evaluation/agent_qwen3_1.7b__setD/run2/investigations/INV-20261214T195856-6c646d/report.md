# Incident report: case C146309

- Investigation ID: `INV-20261214T195856-6c646d` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal web traffic characteristics, including HTTP GET and error status responses, and aligns with the class profile for 'web' in the training data. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The connection state is 'SF' (Established), and the traffic involves a high volume of packets and bytes, which are within the normal range for web traffic. [E01.benign_share_conn_state, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The detector predicts the traffic as 'web' with a score of 0.9996, indicating a high confidence level, but the model's attribution suggests potential attack behavior. [E02.prediction, E03.explanation]
4. The traffic includes a high HTTP error status response (http_status_error = 1) and a high number of packets sent by the originator, which are typical for web traffic but may indicate an attack mechanism. [E01.http_status_error, E01.src_pkts]

## Security interpretation

1. The observed traffic is classified as 'web' by the detector, but the model's attribution suggests potential attack behavior, indicating a possible attack mechanism. [E04.OWASP_XSS-1#p3, E04.CAPEC-469#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, such as the high HTTP error status response and the high packet volume, are within the normal range for web traffic, but the model's prediction indicates a high confidence level for the 'web' class. [E04.OWASP_XSS-1#p3, E04.CAPEC-469#p1, E01.http_status_error, E01.src_pkts]

## Alternative explanations

1. The traffic may be a legitimate web request with a high error status response, but the model's prediction indicates a high confidence level for the 'web' class.
2. The traffic may be a legitimate web request with a high packet volume, but the model's prediction indicates a high confidence level for the 'web' class.

## Uncertainty

The traffic characteristics are within the normal range for web traffic, but the model's prediction indicates a high confidence level for the 'web' class. However, the model's attribution suggests potential attack behavior, which is not fully confirmed by the evidence. The evidence is sufficient to support the prediction, but the attribution is not fully conclusive.

## Limitations

1. The evidence does not provide sufficient information to confirm whether the traffic is an attack or a legitimate web request.
2. The model's attribution suggests potential attack behavior, but the evidence does not provide sufficient information to confirm this.

## Recommended response

Further analysis is required to confirm whether the traffic is an attack or a legitimate web request. The evidence is sufficient to support the prediction, but the attribution is not fully conclusive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T195856-6c646d-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T195856-6c646d-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T195856-6c646d-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T195856-6c646d-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.benign_share_conn_state | `INV-20261214T195856-6c646d-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkts | `INV-20261214T195856-6c646d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T195856-6c646d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T195856-6c646d-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T195856-6c646d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T195856-6c646d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.http_status_error | `INV-20261214T195856-6c646d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p3 | `INV-20261214T195856-6c646d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E04.CAPEC-469#p1 | `INV-20261214T195856-6c646d-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'SF' (Established), and the traffic involves a high volume of packets and bytes, which are withi" (M_magnitude)
  - Unsupported: "The traffic includes a high HTTP error status response (http_status_error = 1) and a high number of packets sent by the " (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 21247 prompt + 1180 completion tokens, 30.87 s total (0.816 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.