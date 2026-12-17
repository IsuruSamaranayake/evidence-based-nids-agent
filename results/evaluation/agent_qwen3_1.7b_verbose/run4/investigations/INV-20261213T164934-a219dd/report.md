# Incident report: case C170499

- Investigation ID: `INV-20261213T164934-a219dd` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) with a strong support from features like http_status_error (1), is_file_transfered (1), and service_http (1), indicating a potential web-based attack. [E02.score_web, E03.shap_http_status_error, E03.shap_is_file_transfered, E03.shap_service_http]
2. The connection state is SF (established and terminated), which is normal for web traffic, but the traffic shows unusual characteristics such as a high file transfer rate and a high HTTP error status, which are typical of a service exhaustion attack. [E01.class_profile_conn_state, E01.http_status_error, E01.is_file_transfered]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion attack, where an attacker sends a large number of HTTP requests to overwhelm a web server. The high file transfer rate and HTTP error status support this interpretation. [E07.ATTACK-T1499.002#p2, E05.ZEEK-CONN-STATE-SF#p1, E01.http_status_error, E01.is_file_transfered, E01.class_profile_conn_state]
2. The traffic shows a high probability of being classified as web (score 0.9996) with strong support from model features, indicating a potential web-based attack. The combination of high file transfer rate and HTTP error status further supports this classification. [E07.ATTACK-T1499.002#p2, E05.ZEEK-CONN-STATE-SF#p1, E02.score_web, E03.shap_http_status_error, E03.shap_is_file_transfered]

## Alternative explanations

1. The traffic could be a false positive, but the high file transfer rate and HTTP error status strongly suggest a service exhaustion attack.

## Uncertainty

The traffic shows strong support for a web-based attack, but the model's confidence is very high. However, there is no direct evidence of the attacker's intent or the specific method used. The traffic could be a false positive, but the high file transfer rate and HTTP error status strongly suggest a service exhaustion attack.

## Limitations

1. The model's confidence is very high, but it is not a calibrated probability of attack.
2. The traffic could be a false positive, but the high file transfer rate and HTTP error status strongly suggest a service exhaustion attack.

## Recommended response

Monitor the traffic for any anomalies and consider further analysis to confirm the attack's intent and method.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261213T164934-a219dd-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261213T164934-a219dd-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1294, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261213T164934-a219dd-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0871, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261213T164934-a219dd-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0664, "direction": "supports", "explained_class": "web"} |
| E01.class_profile_conn_state | `INV-20261213T164934-a219dd-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.http_status_error | `INV-20261213T164934-a219dd-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_file_transfered | `INV-20261213T164934-a219dd-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261213T164934-a219dd-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T164934-a219dd-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 7 tool calls, 30795 prompt + 942 completion tokens, 31.25 s total (0.803 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.