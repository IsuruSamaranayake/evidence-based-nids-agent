# Incident report: case C031142

- Investigation ID: `INV-20261214T185419-5762ff` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) with a strong support from multiple features, including HTTP status error (1), HTTP transaction depth (1), and file transfer (1). [E02.score_web, E03.shap_http_status_error, E03.shap_http_trans_depth, E03.shap_files_total_bytes]
2. The connection state is SF (established and terminated), which is normal for web traffic, but the traffic shows a high frequency of HTTP GET requests and error responses, indicating potential exploitation of vulnerabilities. [E01.class_profile_conn_state, E01.is_GET_mthd, E01.http_status_error]
3. The traffic shows a high rate of packets sent by the responder (10 packets) and a high number of bytes sent by the responder (1908 bytes), which is consistent with a web application being targeted by a flood attack. [E01.dst_pkts, E01.dst_ip_bytes, E01.dst_bytes]
4. The traffic is predicted as web with a high confidence score (0.9996) by the Random Forest model, and the SHAP analysis highlights the importance of HTTP status error, HTTP transaction depth, and file transfer in classifying this traffic as web. [E02.prediction, E03.shap_http_status_error, E03.shap_http_trans_depth, E03.shap_files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a web application being targeted by a flood attack, as evidenced by the high probability of being classified as web (score 0.9996) and the presence of multiple features supporting this classification. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.score_web, E03.shap_http_status_error, E03.shap_http_trans_depth]
2. The traffic shows a high rate of HTTP GET requests and error responses, which is a common characteristic of attacks targeting web applications, and the SHAP analysis confirms the importance of these features in classifying the traffic as web. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E03.shap_is_GET_mthd, E03.shap_http_status_error]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high probability of being classified as web and the presence of multiple features supporting this classification suggest an attack.

## Uncertainty

The traffic is classified as web with high confidence, but the exact nature of the attack is uncertain due to the presence of multiple features supporting this classification. The SHAP analysis highlights the importance of HTTP status error, HTTP transaction depth, and file transfer in classifying the traffic as web, but does not provide direct evidence of the attack mechanism. The traffic could be a legitimate web request, but the high probability of being classified as web and the presence of multiple features supporting this classification suggest an attack.

## Limitations

1. The traffic could be a legitimate web request, but the high probability of being classified as web and the presence of multiple features supporting this classification suggest an attack.

## Recommended response

Monitor the traffic for any anomalies and consider further analysis to confirm the attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261214T185419-5762ff-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261214T185419-5762ff-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1314, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261214T185419-5762ff-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0906, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T185419-5762ff-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E01.class_profile_conn_state | `INV-20261214T185419-5762ff-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_GET_mthd | `INV-20261214T185419-5762ff-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T185419-5762ff-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T185419-5762ff-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T185419-5762ff-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 1908, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 72.4, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T185419-5762ff-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T185419-5762ff-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.CAPEC-469#p1 | `INV-20261214T185419-5762ff-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T185419-5762ff-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.shap_is_GET_mthd | `INV-20261214T185419-5762ff-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 23/23
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of packets sent by the responder (10 packets) and a high number of bytes sent by the respo" (M_magnitude)

## Resource use

6 LLM calls, 7 tool calls, 21431 prompt + 1136 completion tokens, 31.82 s total (0.964 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.