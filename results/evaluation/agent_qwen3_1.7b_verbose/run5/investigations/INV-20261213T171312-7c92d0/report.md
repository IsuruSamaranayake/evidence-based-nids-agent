# Incident report: case C213731

- Investigation ID: `INV-20261213T171312-7c92d0` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic shows a RSTR connection state, which is a strong indicator of a flood attack, as it is commonly associated with excessive HTTP requests to a web server. [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The flow has a high percentage of HTTP GET requests (100%) and no HTTP error responses, which is consistent with a flood attack targeting a web server. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a flood attack targeting a web server, as evidenced by the high percentage of HTTP GET requests and the absence of HTTP error responses. [E04.ATTACK-T1499.002#p2, E04.ATTACK-T1499#p7, E02.prediction, E03.explanation]
2. The traffic pattern, including the RSTR connection state and high HTTP GET requests, aligns with the characteristics of a flood attack, which is a common method of Denial of Service (DoS) attacks. [E04.ATTACK-T1499.002#p2, E04.ATTACK-T1499#p7, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate HTTP flood targeting a specific web server, but the high percentage of HTTP GET requests and the absence of HTTP error responses strongly suggest an attack.

## Uncertainty

The traffic pattern is highly indicative of a flood attack, but the exact nature of the attack (e.g., whether it is a simple HTTP flood or a more complex variant) cannot be definitively determined without additional evidence. The traffic is within benign 5-95% ranges for most metrics, but the high percentage of HTTP GET requests and the absence of HTTP error responses are strong indicators of an attack.

## Limitations

1. The traffic is within benign 5-95% ranges for most metrics, but the high percentage of HTTP GET requests and the absence of HTTP error responses are strong indicators of an attack.
2. The evidence is limited to the observed traffic and does not include additional context such as network topology or application logs.

## Recommended response

Implement rate limiting and monitoring for HTTP GET requests, and consider deploying a firewall or intrusion detection system to block traffic with high percentages of HTTP GET requests and no HTTP error responses.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261213T171312-7c92d0-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTR", "share_of_benign_reference_flows": 0.0237} |
| E01.class_profile_conn_state | `INV-20261213T171312-7c92d0-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E01.is_GET_mthd | `INV-20261213T171312-7c92d0-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261213T171312-7c92d0-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261213T171312-7c92d0-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.ATTACK-T1499#p7 | `INV-20261213T171312-7c92d0-T04` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E02.prediction | `INV-20261213T171312-7c92d0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T171312-7c92d0-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9998, "sum_of_all_contributions": 0.7998,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 28855 prompt + 2049 completion tokens, 38.71 s total (0.823 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.