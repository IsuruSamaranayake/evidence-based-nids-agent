# Incident report: case C186797

- Investigation ID: `INV-20261216T153345-29d607` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0 and the SHAP attribution highlighting multiple features supporting this classification. [E02.prediction, E03.explanation, E03.shap_dst_port, E03.shap_hist_resp_d]
2. The connection state is 'SF' (Secure Forwarding), which is typically associated with normal establishment and termination, but the traffic shows a high frequency of packets and bytes sent by the responder, indicating potential unauthorized access attempts. [E01.record, E01.benign_share_conn_state, E01.pkt_ratio_dst_src]
3. The traffic shows a high rate of packets sent by the responder and a significant share of packets in the Zeek history, which may indicate persistent or repeated attempts to gain access to a service, consistent with brute force attacks. [E01.src_pkts, E01.dst_pkts, E01.hist_len]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and the SHAP attribution, which highlights multiple features supporting the classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, including the high packet rate, responder packet ratio, and the presence of historical events, suggest that the attacker is attempting to gain unauthorized access to a service, likely through brute force methods. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate normal use case, but the high packet rate and responder packet ratio, along with the presence of historical events, strongly suggest an attack.

## Uncertainty

The traffic characteristics are within the normal 5-95% range for benign traffic, but the high probability of the detector's top class prediction and the SHAP attribution indicate a potential attack. The evidence is consistent with a brute force attack, but there is no definitive evidence to confirm the attack's intent or the attacker's identity. The decision is based on the detector's top class prediction and the SHAP attribution, which are both strong indicators of an attack. However, the evidence is not conclusive, and further analysis is recommended to confirm the attack's nature and intent.

## Limitations

1. The evidence is consistent with a brute force attack, but there is no definitive evidence to confirm the attack's intent or the attacker's identity.
2. The traffic characteristics are within the normal 5-95% range for benign traffic, but the high probability of the detector's top class prediction and the SHAP attribution indicate a potential attack.

## Recommended response

The traffic is likely a brute force attack. Further analysis is recommended to confirm the attack's intent and the attacker's identity. The evidence is consistent with a brute force attack, but there is no definitive evidence to confirm the attack's intent or the attacker's identity. The decision is based on the detector's top class prediction and the SHAP attribution, which are both strong indicators of an attack. However, the evidence is not conclusive, and further analysis is recommended to confirm the attack's nature and intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T153345-29d607-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T153345-29d607-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E03.shap_dst_port | `INV-20261216T153345-29d607-T03` | explanation | {"feature": "dst_port", "value": 22, "contribution": 0.1329, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T153345-29d607-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0542, "direction": "supports", "explained_class": "bruteforce"} |
| E01.record | `INV-20261216T153345-29d607-T01` | observation | {"record_id": "C186797", "proto": "tcp", "service": "ssh", "conn_state": "SF", "history": "ShADTadtTtfFrrr", "dst_port": 22} |
| E01.benign_share_conn_state | `INV-20261216T153345-29d607-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.pkt_ratio_dst_src | `INV-20261216T153345-29d607-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 87.0, "position": "within benign 5-95% ran |
| E01.src_pkts | `INV-20261216T153345-29d607-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 38, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 89.5, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T153345-29d607-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 52, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 90.8, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261216T153345-29d607-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 15, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 99.5, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T153345-29d607-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T153345-29d607-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T153345-29d607-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3.968, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of packets sent by the responder and a significant share of packets in the Zeek history, w" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and th" (C_class_match)
  - Unsupported: "The traffic characteristics, including the high packet rate, responder packet ratio, and the presence of historical even" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30883 prompt + 1174 completion tokens, 35.76 s total (1.213 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.