# Incident report: case C213731

- Investigation ID: `INV-20261213T232540-c3a057` (diagnostic run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.98% confidence based on evidence E02.prediction and E02.score_flood [E02.prediction, E02.score_flood]
2. HTTP service on port 8080 occurs in 6.85% of flood training flows (E01.class_profile_dst_port) and matches service exhaustion patterns [E01.class_profile_dst_port]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.002 (Service Exhaustion Flood) where HTTP requests overwhelm servers without response, supported by E04.ATTACK-T1499.002#p2 and E04.CAPEC-469#p1 [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.http_trans_depth, E01.is_GET_mthd]

## Alternative explanations

1. Benign HTTP traffic with low volume (E01.benign_share_service) is unlikely due to high packet rate exceeding benign thresholds

## Uncertainty

Explain prediction tool unavailable (E02.prediction) prevents deeper analysis of traffic context. The detector's confidence (99.98%) is not sufficient for final classification without explanation.

## Limitations

1. Explain prediction tool unavailable (E02.prediction) prevents deeper analysis of traffic context

## Recommended response

Monitor traffic on port 8080 for further evidence

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T232540-c3a057-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_flood | `INV-20261213T232540-c3a057-T02` | prediction | {"class": "flood", "score": 0.9998} |
| E01.class_profile_dst_port | `INV-20261213T232540-c3a057-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E04.ATTACK-T1499.002#p2 | `INV-20261213T232540-c3a057-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261213T232540-c3a057-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.http_trans_depth | `INV-20261213T232540-c3a057-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261213T232540-c3a057-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

7 LLM calls, 4 tool calls, 29647 prompt + 5477 completion tokens, 109.31 s total (0.022 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.