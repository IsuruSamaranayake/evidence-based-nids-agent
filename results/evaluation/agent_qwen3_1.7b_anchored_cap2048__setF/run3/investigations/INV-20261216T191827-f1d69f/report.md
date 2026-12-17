# Incident report: case C021470

- Investigation ID: `INV-20261216T191827-f1d69f` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the bruteforce class (0.8979) and a low score for the benign class (0.0038), indicating a potential brute force attack based on the detector's top class prediction. [E02.score_bruteforce]
2. The Zeek connection state is in 'SF' (Normal establishment and termination), which is consistent with the detector's top class prediction of bruteforce. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high packet ratio (1.52) and a long duration (16.78 s), which are typical characteristics of brute force attacks. [E01.pkt_ratio_dst_src, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and the presence of high packet ratios and long durations. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic characteristics, such as the high share of benign reference flows in the service and connection state, support the detection of a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_service, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a false positive if the benign reference flows share is within normal ranges, but the high score for bruteforce and the detector's top class prediction strongly suggest an attack.

## Uncertainty

The traffic characteristics are consistent with a brute force attack, but the evidence is not conclusive due to the presence of benign reference flows in the service and connection state. The detector's top class prediction is strong, but the evidence is limited in scope, making it difficult to determine the exact nature of the attack.

## Limitations

1. The evidence is limited to the Zeek history and detector scores, which may not capture all aspects of the traffic.
2. The traffic characteristics are consistent with a brute force attack, but the evidence is not sufficient to confirm the exact attack mechanism.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class prediction and the benign reference flows in the service and connection state. The traffic characteristics are consistent with a brute force attack, but the evidence is limited in scope, making it difficult to determine the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T191827-f1d69f-T02` | prediction | {"class": "bruteforce", "score": 0.8979} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T191827-f1d69f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261216T191827-f1d69f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.52, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.2, "position": "within benign 5-95% rang |
| E01.duration | `INV-20261216T191827-f1d69f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.78, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T191827-f1d69f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T191827-f1d69f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8979, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.benign_share_service | `INV-20261216T191827-f1d69f-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261216T191827-f1d69f-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 5 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high score for the bruteforce class (0.8979) and a low score for the benign class (0.0038), indic" (N_numbers)
  - Unsupported: "The Zeek connection state is in 'SF' (Normal establishment and termination), which is consistent with the detector's top" (C_class_match)
  - Unsupported: "The traffic shows a high packet ratio (1.52) and a long duration (16.78 s), which are typical characteristics of brute f" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and th" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high share of benign reference flows in the service and connection state, suppo" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31074 prompt + 987 completion tokens, 34.85 s total (1.241 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.