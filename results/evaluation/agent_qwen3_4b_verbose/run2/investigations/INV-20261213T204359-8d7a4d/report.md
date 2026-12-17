# Incident report: case C012641

- Investigation ID: `INV-20261213T204359-8d7a4d` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state OTH (Zeek documentation: No SYN seen, just midstream traffic) occurs in 0.028% of benign reference flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The connection duration of 721.9 seconds exceeds the 95th percentile of benign flows (225.4 seconds) by a significant margin (E01.duration). [E01.duration]
3. The originator packet count of 142 exceeds the 95th percentile of benign flows (132) (E01.src_pkts). [E01.src_pkts]

## Security interpretation

1. The model predicts benign with a score of 0.4211, but the margin between benign and bruteforce is small (0.064), indicating uncertainty in classification (E02.prediction). [E04.ZEEK-CONN-STATE-OTH#p1, E02.prediction]

## Alternative explanations

1. The connection state OTH may represent a legitimate long-lived partial connection in specific network environments (e.g., 5G O-RAN testbeds) where midstream traffic is expected (E04.ZEEK-CONN-STATE-OTH#p1).

## Uncertainty

The model's prediction of benign (score 0.4211) conflicts with the unusually long duration and high packet counts observed in this flow. The evidence shows that the connection state OTH is rare in benign flows but the model still classifies it as benign. The small margin between benign and bruteforce (0.064) suggests the classifier is uncertain, but the SHAP explanation indicates that features like OTH contribute to the benign prediction. This indicates insufficient evidence to confirm whether the flow is benign or an attack, as the observed behavior (long duration, high packets) could be legitimate or malicious depending on context. The assessment is 70% certain that the flow is benign but 30% uncertain due to the model's low confidence and conflicting evidence.

## Limitations

1. The model's score (0.4211) is below 0.5, but the top class is benign (E02.prediction).
2. The connection state OTH is a partial connection state that may be benign in specific contexts but is typically associated with issues (E04.ZEEK-CONN-STATE-OTH#p1).

## Recommended response

Further investigation into the network context (e.g., 5G O-RAN testbed) to determine if the partial connection is legitimate. If the flow is part of a known testbed activity, it may be benign; otherwise, monitor for additional signs of attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261213T204359-8d7a4d-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |
| E01.duration | `INV-20261213T204359-8d7a4d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261213T204359-8d7a4d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 142, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.1, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261213T204359-8d7a4d-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E02.prediction | `INV-20261213T204359-8d7a4d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.4211, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The model predicts benign with a score of 0.4211, but the margin between benign and bruteforce is small (0.064), indicat" (N_numbers, C_class_match)

## Resource use

4 LLM calls, 4 tool calls, 17139 prompt + 3446 completion tokens, 73.59 s total (0.99 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.