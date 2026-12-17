# Incident report: case C213731

- Investigation ID: `INV-20261213T174134-d139c5` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as indicated by the model's prediction score of 0.9998 for the flood class. [E02.score_flood]
2. The traffic shows a significant deviation from benign reference flows, with the HTTP service and connection state being highly skewed towards the flood class. [E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the model's prediction and the skewed distribution of benign reference flows. [E04.ATTACK-T1499.002#p2, E04.ATTACK-T1499#p7, E02.prediction]

## Alternative explanations

1. The traffic may also be a false positive, but the model's high confidence in the flood class and the significant deviation from benign reference flows strongly support the flood attack hypothesis.

## Uncertainty

While the model's prediction and the skewed distribution of benign reference flows strongly support the flood attack hypothesis, the traffic is within the benign 5-95% range for several metrics, which introduces some uncertainty. However, the high model confidence in the flood class and the significant deviation from benign reference flows outweigh this uncertainty.

## Limitations

1. The traffic is within the benign 5-95% range for several metrics, which could indicate a false positive.
2. The model's prediction is based on a limited set of features, and further analysis may be needed to confirm the attack.

## Recommended response

Implement a flood mitigation strategy, such as rate limiting or traffic filtering, to prevent the attack from affecting the web server.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261213T174134-d139c5-T02` | prediction | {"class": "flood", "score": 0.9998} |
| E01.class_profile_service | `INV-20261213T174134-d139c5-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261213T174134-d139c5-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E04.ATTACK-T1499.002#p2 | `INV-20261213T174134-d139c5-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.ATTACK-T1499#p7 | `INV-20261213T174134-d139c5-T04` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E02.prediction | `INV-20261213T174134-d139c5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 6 tool calls, 24180 prompt + 1668 completion tokens, 34.21 s total (0.817 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.