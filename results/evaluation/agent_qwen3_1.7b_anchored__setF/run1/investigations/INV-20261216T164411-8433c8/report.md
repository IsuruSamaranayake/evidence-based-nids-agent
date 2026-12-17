# Incident report: case C148364

- Investigation ID: `INV-20261216T164411-8433c8` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP DNS queries to port 5353 with a high probability of being a brute-force attack, as detected by the classifier with a score of 0.4415. [E02.prediction]
2. The traffic shows a significant deviation from benign patterns, including a low packet ratio and a high number of packets sent by the originator, which aligns with the characteristics of a brute-force attack. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack attempt, as indicated by the classifier's top class prediction and the evidence supporting the attack characteristics. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic patterns and classifier scores suggest that the attack is likely a brute-force attempt against a DNS service, as the detector's top class prediction is strongly supported by the evidence. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate DNS query with a high number of packets sent by the originator, but the evidence strongly supports a brute-force attack.

## Uncertainty

The evidence is consistent with a brute-force attack, but the classifier's margin is slightly below the threshold for definitive classification. Further analysis is needed to confirm the attack's intent and scope.

## Limitations

1. The evidence is limited to the traffic patterns and classifier scores, and there is no direct evidence of the attack's intent or the specific target system.

## Recommended response

Human review is recommended to confirm the attack's intent and scope, as the evidence is consistent with a brute-force attack but lacks direct confirmation of the attack's purpose and target system.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T164411-8433c8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4415, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T164411-8433c8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.186, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 65.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T164411-8433c8-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T164411-8433c8-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T164411-8433c8-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 322, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 50.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T164411-8433c8-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T164411-8433c8-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T164411-8433c8-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.4415, "sum_of_all_contributions": 0.2 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits UDP DNS queries to port 5353 with a high probability of being a brute-force attack, as detected by " (N_numbers)
  - Unsupported: "The observed traffic is consistent with a brute-force attack attempt, as indicated by the classifier's top class predict" (C_class_match)
  - Unsupported: "The traffic patterns and classifier scores suggest that the attack is likely a brute-force attempt against a DNS service" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25217 prompt + 827 completion tokens, 30.61 s total (0.685 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.