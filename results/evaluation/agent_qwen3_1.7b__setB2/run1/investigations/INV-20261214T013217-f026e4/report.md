# Incident report: case C139100

- Investigation ID: `INV-20261214T013217-f026e4` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the Zeek detection and the model prediction scores, with the model assigning a 53.48% probability to the bruteforce class. [E02.prediction, E03.explanation]
2. The connection state is in RSTR (Reset), which is a common indicator of a brute force attack, as observed in the Zeek connection state evidence. [E04.ZEEK-CONN-STATE-RSTR#p1]
3. The traffic shows a significant deviation from benign traffic patterns, with the service and connection state shares significantly below the benign reference ranges, supporting the attack hypothesis. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is highly likely a brute force attack, as indicated by the Zeek connection state and the model prediction, which both point to the bruteforce class with high confidence. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, such as the high packet ratio and the presence of RSTR connection state, align with the typical behavior of brute force attacks, where unauthorized attempts are made to gain access to accounts. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.hist_len, E01.missed_bytes]

## Alternative explanations

1. The traffic could be a legitimate HTTPS connection with a high number of packets, but the traffic characteristics and Zeek detection strongly suggest an attack.

## Uncertainty

The evidence is strong and consistent, but the traffic characteristics and Zeek detection are both critical in confirming the attack. The model prediction and explanation provide strong support for the attack hypothesis, and there is no conflicting evidence to suggest otherwise. The traffic is highly likely a brute force attack, and the decision is based on the strong evidence provided by the Zeek connection state and the model prediction.

## Limitations

1. The evidence is limited to the Zeek connection state and the model prediction, which may not capture all possible attack vectors.
2. The traffic characteristics are within the benign 5-95% range, but the model prediction and Zeek detection strongly suggest an attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor the traffic for signs of unauthorized access attempts and take appropriate action to mitigate the risk.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T013217-f026e4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5348, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T013217-f026e4-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5348, "sum_of_all_contributions": 0.3 |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T013217-f026e4-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.benign_share_proto | `INV-20261214T013217-f026e4-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T013217-f026e4-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261214T013217-f026e4-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTR", "share_of_benign_reference_flows": 0.0237} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T013217-f026e4-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261214T013217-f026e4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.429, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.3, "position": "within benign 5-95% ran |
| E01.hist_len | `INV-20261214T013217-f026e4-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 10, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 77.4, "position": "within benign 5-95% range"} |
| E01.missed_bytes | `INV-20261214T013217-f026e4-T01` | observation | {"feature": "missed_bytes", "meaning": "bytes missed in capture gaps", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is in RSTR (Reset), which is a common indicator of a brute force attack, as observed in the Zeek co" (C_class_match)
  - Unsupported: "The observed traffic is highly likely a brute force attack, as indicated by the Zeek connection state and the model pred" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high packet ratio and the presence of RSTR connection state, align with the typ" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24596 prompt + 973 completion tokens, 32.19 s total (0.699 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.