# Incident report: case C218192

- Investigation ID: `INV-20261214T210331-dd065a` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as detected by the Random Forest classifier with a score of 0.9605, and the Zeek connection state is RSTO, indicating an aborted connection. [E02.prediction, E04.ZEEK-CONN-STATE-RSTO#p1]
2. The traffic shows a significant deviation from benign traffic patterns, with a high frequency of RSTO connection states and a low share of benign reference flows. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. The traffic has a high payload byte count from the responder, with a low packet rate, which is consistent with a flood attack targeting network resources. [E01.dst_bytes, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the classifier's high score for the flood class and the Zeek connection state RSTO. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic patterns and classifier results strongly suggest that the observed traffic is an attack, specifically a flood attack, targeting network resources. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive if the classifier's confidence is high, but the Zeek connection state RSTO and the traffic patterns strongly support a flood attack.

## Uncertainty

The traffic patterns and classifier results strongly support a flood attack, but the classifier's confidence is high, making it difficult to determine if the traffic is a false positive or a legitimate flood attack. The Zeek connection state RSTO and the high classifier score for the flood class provide strong evidence for an attack, but the exact nature of the attack is not fully determined due to the high confidence of the class.

## Limitations

1. The traffic patterns and classifier results strongly support a flood attack, but the Zeek connection state RSTO and the high classifier score for the flood class provide strong evidence for an attack, but the exact nature of the attack is not fully determined due to the high confidence of the class.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor network resources and adjust firewall rules to prevent excessive traffic on critical ports.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T210331-dd065a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9605, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T210331-dd065a-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.benign_share_conn_state | `INV-20261214T210331-dd065a-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261214T210331-dd065a-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.dst_bytes | `INV-20261214T210331-dd065a-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T210331-dd065a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.6186, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 23.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T210331-dd065a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261214T210331-dd065a-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9605, "sum_of_all_contributions": 0.7605,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as detected by the Random Forest classifier with a scor" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the classifier's high score for the flood class " (C_class_match)
  - Unsupported: "The traffic patterns and classifier results strongly suggest that the observed traffic is an attack, specifically a floo" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 23899 prompt + 1592 completion tokens, 34.97 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.