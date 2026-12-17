# Incident report: case C170013

- Investigation ID: `INV-20261214T071708-03d4e6` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the high score from the prediction model (0.8426) and the SHAP attribution highlighting the significance of features like src_pkt_rate (26340.0) and bytes_per_src_pkt (79.09) in supporting the bruteforce class [E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]
2. The connection state is SF (established and terminated), which is typically associated with normal traffic, but the traffic patterns and packet rates deviate significantly from the benign reference flows, indicating potential malicious activity [E01.benign_share_conn_state, E01.duration, E01.src_pkt_rate]
3. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 26340.0), which is above the benign 95th percentile, suggesting a possible brute force or flood attack [E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the prediction model and SHAP attribution, which highlight the role of high packet rates and specific packet characteristics in the attack [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]
2. The traffic patterns and packet rates deviate from the benign reference flows, indicating potential malicious activity, although the traffic is within the benign 5-95% range for some metrics [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a legitimate normal traffic pattern, but the deviation from the benign reference flows and the high packet rates suggest a potential attack

## Uncertainty

The traffic is highly suspicious and indicates a potential brute force attack, but the evidence is limited to the prediction model and SHAP attribution, which may not provide a complete picture of the attack's scope or the exact nature of the malicious activity. The traffic is within the benign 5-95% range for some metrics, but the deviation from the reference flows and the high packet rates suggest a potential attack. The evidence is sufficient to determine the traffic is an attack, but further analysis may be required to confirm the exact nature of the attack.

## Limitations

1. The evidence is limited to the prediction model and SHAP attribution, which may not provide a complete picture of the attack's scope or the exact nature of the malicious activity
2. The traffic is within the benign 5-95% range for some metrics, but the deviation from the reference flows and the high packet rates suggest a potential attack

## Recommended response

Implement additional monitoring and analysis to confirm the nature of the traffic and to investigate potential malicious activity. Consider deploying additional detection mechanisms to identify and mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T071708-03d4e6-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8426, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T071708-03d4e6-T03` | explanation | {"feature": "src_pkt_rate", "value": 26340.0, "contribution": 0.0425, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T071708-03d4e6-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0429, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261214T071708-03d4e6-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T071708-03d4e6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000253, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.3, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261214T071708-03d4e6-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 26340.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 99.7, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T071708-03d4e6-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T071708-03d4e6-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the prediction model and SHAP attribution," (C_class_match)

## Resource use

9 LLM calls, 6 tool calls, 34311 prompt + 2793 completion tokens, 47.23 s total (0.676 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.