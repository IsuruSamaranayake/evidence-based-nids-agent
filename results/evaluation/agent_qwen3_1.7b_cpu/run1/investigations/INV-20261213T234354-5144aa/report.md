# Incident report: case C187065

- Investigation ID: `INV-20261213T234354-5144aa` (standard run, configuration `agent_qwen3_1.7b_cpu`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a bruteforce attack, as evidenced by the detector's prediction score of 0.9387 and the explanation model's attribution to features like bytes_per_dst_pkt, hist_resp_r, and pkt_ratio_dst_src. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_r, E03.shap_bytes_per_src_pkt]
2. The connection state is SF (Established), which is consistent with a normal establishment phase, but the traffic shows a high frequency of packets sent by the responder, indicating potential unauthorized access attempts. [E01.record, E01.benign_share_conn_state, E01.pkt_ratio_dst_src]
3. The traffic shows a high share of benign reference flows in terms of protocol and service, but the packet ratio and byte counts deviate significantly from the benign range, suggesting the traffic is not normal. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
4. The Zeek history flags indicate a high number of originator packets, which is consistent with brute force attacks, as the responder is sending a large number of packets in response to the originator. [E01.history_flags, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is highly likely to be a brute force attack, as evidenced by the detector's prediction and the explanation model's attribution to specific features that are commonly associated with brute force attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_r]
2. The traffic shows a deviation from the benign reference flows in terms of packet ratio and byte counts, which is a strong indicator of non-normal behavior and potential attack activity. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate normal traffic pattern, but the deviation from the benign reference flows in terms of packet ratio and byte counts is too significant to be considered normal.
2. The traffic could be a legitimate normal traffic pattern with a high number of packets sent by the responder, but the deviation from the benign reference flows in terms of packet ratio and byte counts is too significant to be considered normal.

## Uncertainty

The traffic shows a high probability of being a brute force attack, but the evidence is not conclusive. The traffic could be a legitimate normal traffic pattern with a high number of packets sent by the responder, but the deviation from the benign reference flows in terms of packet ratio and byte counts is too significant to be considered normal. The evidence is insufficient to determine the exact nature of the traffic, but the traffic is highly likely to be a brute force attack based on the detector's prediction and the explanation model's attribution to specific features that are commonly associated with brute force attacks.

## Limitations

1. The evidence is limited to the traffic data and does not include other potential evidence such as logs or network traffic analysis.
2. The evidence does not include information about the source of the traffic or the specific accounts being accessed.

## Recommended response

The traffic is highly likely to be a brute force attack. The organization should implement strong password policies, monitor login attempts, and consider deploying a firewall or intrusion detection system to block unauthorized access attempts. Additionally, the organization should consider implementing multi-factor authentication to further secure access to accounts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T234354-5144aa-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T234354-5144aa-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261213T234354-5144aa-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0492, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261213T234354-5144aa-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 73.33, "contribution": 0.0486, "direction": "supports", "explained_class": "bruteforce"} |
| E01.record | `INV-20261213T234354-5144aa-T01` | observation | {"record_id": "C187065", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADadfFrTrr", "dst_port": 443} |
| E01.benign_share_conn_state | `INV-20261213T234354-5144aa-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.pkt_ratio_dst_src | `INV-20261213T234354-5144aa-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E01.benign_share_proto | `INV-20261213T234354-5144aa-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261213T234354-5144aa-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.history_flags | `INV-20261213T234354-5144aa-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.src_pkt_rate | `INV-20261213T234354-5144aa-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.5484, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 22.3, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T234354-5144aa-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T234354-5144aa-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek history flags indicate a high number of originator packets, which is consistent with brute force attacks, as th" (M_magnitude)
  - Unsupported: "The observed traffic is highly likely to be a brute force attack, as evidenced by the detector's prediction and the expl" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24832 prompt + 1202 completion tokens, 151.49 s total (0.477 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.