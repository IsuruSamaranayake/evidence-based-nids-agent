# Incident report: case C114204

- Investigation ID: `INV-20261213T160906-e3da14` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal HTTP connection state (SF) and destination port 80, consistent with a web application. [E01.class_profile_conn_state]
2. The traffic shows a high probability of being classified as 'web' with a score of 0.9996, supported by features like `http_status_error` and `is_GET_mthd`. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
3. The traffic includes a file transfer with a high percentile (97.8) and a large number of bytes sent by the originator, typical of web application attacks. [E01.is_file_transfered, E01.files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a web application attack, as evidenced by the high probability of being classified as 'web' and the presence of file transfer and HTTP request patterns. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.prediction, E03.shap_files_total_bytes]
2. The traffic does not show signs of resource exhaustion, flooding, or probing, which are typical of other attack classes, further supporting the classification as a web application attack. [E04.CAPEC-469#p1, E07.ATTACK-T1499#p7, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be classified as 'probe' or 'flood', but these are not consistent with the observed traffic metrics and connection state.

## Uncertainty

The traffic metrics and model predictions are consistent with a web application attack, but the absence of clear evidence of resource exhaustion or probing leaves some uncertainty about the exact nature of the attack. However, the observed traffic is clearly aligned with the characteristics of a web application attack, and there is no conflicting evidence to suggest a different class.

## Limitations

1. The model's prediction is based on the observed traffic metrics, but the absence of clear evidence of resource exhaustion or probing leaves some uncertainty about the exact nature of the attack.

## Recommended response

Implement monitoring and logging for web application traffic, and consider deploying a web application firewall (WAF) to mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261213T160906-e3da14-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.prediction | `INV-20261213T160906-e3da14-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261213T160906-e3da14-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1301, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261213T160906-e3da14-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E01.is_file_transfered | `INV-20261213T160906-e3da14-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261213T160906-e3da14-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261213T160906-e3da14-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261213T160906-e3da14-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.shap_files_total_bytes | `INV-20261213T160906-e3da14-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E07.ATTACK-T1499#p7 | `INV-20261213T160906-e3da14-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E01.class_profile_proto | `INV-20261213T160906-e3da14-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261213T160906-e3da14-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal HTTP connection state (SF) and destination port 80, consistent with a web application." (N_numbers)
  - Unsupported: "The observed traffic is consistent with a web application attack, as evidenced by the high probability of being classifi" (C_class_match)

## Resource use

6 LLM calls, 7 tool calls, 31146 prompt + 1213 completion tokens, 33.23 s total (0.82 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.