# Incident report: case C123950

- Investigation ID: `INV-20261214T062711-f9c779` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for a web service, with the HTTP GET method used and an HTTP error status returned, which is above the benign 95th percentile. This suggests a potential attack mechanism involving a web application being targeted for exploitation. [E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a high probability of being classified as 'web' by the prediction model, with a score of 0.9996, and the SHAP analysis highlights multiple features supporting this classification, including HTTP status error, file transfer, and destination port. [E02.score_web, E03.shap_http_status_error, E03.shap_files_total_bytes, E03.shap_is_file_transfered]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, where an attacker sends a large number of HTTP requests to overwhelm a web application, leading to a high probability of classification as 'web' by the prediction model. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E02.score_web, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high probability of classification as 'web' and the presence of HTTP status error, file transfer, and destination port strongly support the attack hypothesis.
2. The traffic could be a legitimate web service with a high number of requests, but the high probability of classification as 'web' and the presence of HTTP status error, file transfer, and destination port strongly support the attack hypothesis.

## Uncertainty

The traffic shows a high probability of being classified as 'web' by the prediction model, but the exact nature of the attack is not fully clear due to the high number of features supporting the classification. The traffic could be a false positive, but the high probability of classification as 'web' and the presence of HTTP status error, file transfer, and destination port strongly support the attack hypothesis.

## Limitations

1. The traffic could be a false positive, but the high probability of classification as 'web' and the presence of HTTP status error, file transfer, and destination port strongly support the attack hypothesis.

## Recommended response

Further analysis is recommended to confirm the attack type and to verify if the traffic is indeed a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261214T062711-f9c779-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T062711-f9c779-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261214T062711-f9c779-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261214T062711-f9c779-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1352, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T062711-f9c779-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261214T062711-f9c779-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0875, "direction": "supports", "explained_class": "web"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T062711-f9c779-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261214T062711-f9c779-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

9 LLM calls, 7 tool calls, 38245 prompt + 3722 completion tokens, 54.91 s total (1.259 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.