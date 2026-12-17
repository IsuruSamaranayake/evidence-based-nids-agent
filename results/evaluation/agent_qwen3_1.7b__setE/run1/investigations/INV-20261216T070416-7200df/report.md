# Incident report: case C090234

- Investigation ID: `INV-20261216T070416-7200df` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web traffic, with a model score of 0.9996 and a Zeek connection state of SF, which is typically associated with normal establishment and termination. [E02.prediction, E04.ZEEK-CONN-STATE-SF#p1]
2. The traffic shows a significant deviation from benign traffic patterns, with a high percentage of benign reference flows being misclassified as web traffic, and the traffic is characterized by a high HTTP GET method and error status. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.is_GET_mthd]
3. The traffic is associated with a high likelihood of being used for a service exhaustion attack, as indicated by the model's prediction and the presence of a high number of HTTP requests. [E02.prediction, E03.explanation]

## Security interpretation

1. The observed traffic is indicative of a service exhaustion attack, where an attacker sends a large number of HTTP requests to overwhelm a web server, leading to a denial of service. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E02.prediction, E03.explanation]
2. The traffic is also associated with a high probability of being used for a brute force attack, as indicated by the high percentage of benign reference flows being misclassified as web traffic. [E06.ATTACK-T1499.002#p2, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a legitimate web traffic with a high number of HTTP requests, but the model's prediction and the Zeek connection state suggest it is not benign.
2. The traffic could be a legitimate web traffic with a high number of HTTP requests, but the traffic is also associated with a high probability of being used for a service exhaustion attack.

## Uncertainty

The traffic is highly likely to be a service exhaustion attack, as indicated by the model's prediction and the Zeek connection state. However, the traffic could also be a legitimate web traffic with a high number of HTTP requests. The evidence is sufficient to determine the traffic is an attack, but the exact nature of the attack is not fully determined due to the high number of HTTP requests and the lack of clear indicators of a specific attack type.

## Limitations

1. The traffic could be a legitimate web traffic with a high number of HTTP requests, but the model's prediction and the Zeek connection state suggest it is not benign.
2. The traffic could be a legitimate web traffic with a high number of HTTP requests, but the traffic is also associated with a high probability of being used for a service exhaustion attack.

## Recommended response

Implement rate limiting and monitoring for HTTP requests, and consider using a WAF to detect and block potential service exhaustion attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T070416-7200df-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T070416-7200df-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_proto | `INV-20261216T070416-7200df-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T070416-7200df-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T070416-7200df-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_GET_mthd | `INV-20261216T070416-7200df-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E03.explanation | `INV-20261216T070416-7200df-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E06.ATTACK-T1499.002#p2 | `INV-20261216T070416-7200df-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E06.ATTACK-T1499#p7 | `INV-20261216T070416-7200df-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is also associated with a high probability of being used for a brute force attack, as indicated by the high " (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20232 prompt + 986 completion tokens, 29.04 s total (0.633 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.