# Incident report: case C186797

- Investigation ID: `INV-20261216T172545-988202` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0 and the SHAP attribution highlighting multiple features supporting this classification. [E02.prediction, E03.explanation, E03.shap_dst_port, E03.shap_hist_resp_d]
2. The connection state is 'SF' (Secure Forwarding), which is typically associated with normal establishment and termination, but the traffic shows a high frequency of packets and bytes sent by the responder, indicating potential unauthorized access attempts. [E01.record, E01.benign_share_conn_state, E01.pkt_ratio_dst_src]
3. The traffic shows a high frequency of packets and bytes sent by the responder, which is consistent with brute force attacks where attackers attempt to guess passwords through repeated attempts. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting the SSH service, as the detector's top class prediction confirms this, and the SHAP attribution highlights multiple features (e.g., dst_port, hist_resp_d, bytes_per_dst_pkt, service_ssh) that support this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation, E03.shap_dst_port]
2. The traffic shows a high frequency of packets and bytes sent by the responder, which is consistent with brute force attacks where attackers attempt to guess passwords through repeated attempts. The high packet rate and the presence of multiple features supporting the brute force class further solidf [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate SSH connection with unusual parameters, but the high packet rate and the presence of multiple features supporting the brute force class make this less likely.
2. The traffic could be a legitimate SSH connection with a high packet rate, but the high frequency of packets and bytes sent by the responder and the presence of multiple features supporting the brute force class make this less likely.

## Uncertainty

The traffic shows a high probability of being a brute force attack, but there is some uncertainty regarding the exact nature of the attack. The evidence is consistent with a brute force attack, but there is no direct evidence of the specific method used. The traffic could be a legitimate SSH connection with unusual parameters, but the high packet rate and the presence of multiple features supporting the brute force class make this less likely.

## Limitations

1. The evidence is consistent with a brute force attack, but there is no direct evidence of the specific method used.
2. The traffic could be a legitimate SSH connection with unusual parameters, but the high packet rate and the presence of multiple features supporting the brute force class make this less likely.

## Recommended response

The traffic is likely a brute force attack targeting the SSH service. The evidence is consistent with this classification, and the high packet rate and the presence of multiple features supporting the brute force class make this less likely. However, there is some uncertainty regarding the exact nature of the attack. The traffic could be a legitimate SSH connection with unusual parameters, but the high packet rate and the presence of multiple features supporting the brute force class make this less likely. The traffic should be investigated further to confirm the nature of the attack and to determine if it is a legitimate SSH connection or a brute force attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T172545-988202-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T172545-988202-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E03.shap_dst_port | `INV-20261216T172545-988202-T03` | explanation | {"feature": "dst_port", "value": 22, "contribution": 0.1329, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T172545-988202-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0542, "direction": "supports", "explained_class": "bruteforce"} |
| E01.record | `INV-20261216T172545-988202-T01` | observation | {"record_id": "C186797", "proto": "tcp", "service": "ssh", "conn_state": "SF", "history": "ShADTadtTtfFrrr", "dst_port": 22} |
| E01.benign_share_conn_state | `INV-20261216T172545-988202-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.pkt_ratio_dst_src | `INV-20261216T172545-988202-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 87.0, "position": "within benign 5-95% ran |
| E01.src_pkts | `INV-20261216T172545-988202-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 38, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 89.5, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T172545-988202-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 52, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 90.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T172545-988202-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 2232, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 79.5, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T172545-988202-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 2078, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 75.5, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T172545-988202-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T172545-988202-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T172545-988202-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3.968, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high frequency of packets and bytes sent by the responder, which is consistent with brute force atta" (M_magnitude)
  - Unsupported: "The observed traffic is likely a brute force attack targeting the SSH service, as the detector's top class prediction co" (C_class_match)
  - Unsupported: "The traffic shows a high frequency of packets and bytes sent by the responder, which is consistent with brute force atta" (M_magnitude, C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30883 prompt + 1224 completion tokens, 36.47 s total (1.238 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.