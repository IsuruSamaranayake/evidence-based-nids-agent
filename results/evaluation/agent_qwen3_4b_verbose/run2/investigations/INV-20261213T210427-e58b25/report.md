# Incident report: case C213731

- Investigation ID: `INV-20261213T210427-e58b25` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The flow C213731 exhibits HTTP service on port 8080 with connection state RSTR, as documented in E01.record and E01.class_profile_dst_port. [E01.record, E01.class_profile_dst_port]
2. The detector classifies this flow as flood with 99.98% confidence, as documented in E02.prediction and E02.score_flood. [E02.prediction, E02.score_flood]

## Security interpretation

1. The flow matches the characteristics of HTTP DoS attacks as described in MITRE ATT&CK T1499.002 and CAPEC-469, but the absence of explain_prediction evidence prevents definitive classification. [E03.ATTACK-T1499.002#p2, E03.CAPEC-469#p1, E01.record]

## Alternative explanations

1. The low packet count (8 packets) and short duration (0.05213s) suggest a single burst, but the high packet rate (150.6 pps) and HTTP service profile could indicate a flood attack.

## Uncertainty

The explain_prediction tool was not called, so the feature contributions are unknown and the decision cannot be confirmed as attack without further evidence.

## Limitations

1. The explain_prediction tool was not called, as documented in UNAVAILABLE REQUIRED EVIDENCE

## Recommended response

Investigate further using explain_prediction to understand feature contributions before taking action.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T210427-e58b25-T01` | observation | {"record_id": "C213731", "proto": "tcp", "service": "http", "conn_state": "RSTR", "history": "ShADTar", "dst_port": 8080} |
| E01.class_profile_dst_port | `INV-20261213T210427-e58b25-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E02.prediction | `INV-20261213T210427-e58b25-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_flood | `INV-20261213T210427-e58b25-T02` | prediction | {"class": "flood", "score": 0.9998} |
| E03.ATTACK-T1499.002#p2 | `INV-20261213T210427-e58b25-T03` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.CAPEC-469#p1 | `INV-20261213T210427-e58b25-T03` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

9 LLM calls, 3 tool calls, 44762 prompt + 6705 completion tokens, 143.75 s total (0.034 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.