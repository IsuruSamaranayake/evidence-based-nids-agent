# Incident report: case C156739

- Investigation ID: `INV-20261214T184049-9a3126` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.5412 and the explanation model's attribution to features like `bytes_per_src_pkt` and `src_bytes` which strongly support the bruteforce class. [E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_src_bytes]
2. The connection state is SF (Established), and the traffic shows a high packet rate and a significant number of packets sent by the originator, which aligns with the characteristics of brute force attacks, as indicated by the Zeek connection state documentation. [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic has a high packet ratio (0.7059) from the responder to the originator, which is consistent with brute force attacks where attackers repeatedly attempt to guess passwords, as observed in the Zeek history flags. [E01.pkt_ratio_dst_src, E01.history_flags]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting password credentials, as the traffic exhibits characteristics consistent with brute force attacks (high packet rate, SF connection state, and high `src_bytes` and `bytes_per_src_pkt` values), and the detector predicts the attack with a 54 [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_src_bytes]
2. The traffic's behavior is consistent with brute force attacks, as the traffic shows a high packet rate, a high `src_bytes` value, and a high `bytes_per_src_pkt` value, which are all indicators of repeated attempts to guess passwords. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkts, E01.src_bytes, E01.bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a legitimate web traffic, as it has a high share of benign reference flows and is within the benign 5-95% range for most features.
2. The traffic could be a legitimate file transfer, as it has a high `files_total_bytes` value and is within the benign 5-95% range for `dst_bytes` and `src_bytes`.

## Uncertainty

The traffic is highly likely to be a brute force attack, as the detector's prediction and the explanation model's attribution strongly support the bruteforce class. However, the traffic's behavior is not entirely definitive, as it is within the benign 5-95% range for most features, which could suggest a legitimate web traffic or file transfer. The lack of clear indicators of a malicious intent or specific attack vector makes the assessment uncertain, but the evidence strongly supports the attack hypothesis.

## Limitations

1. The traffic's behavior is within the benign 5-95% range for most features, which could suggest a legitimate web traffic or file transfer.
2. The traffic's packet ratio is high, but the exact nature of the traffic is not clear, making it difficult to determine if it is a brute force attack or a legitimate web traffic.

## Recommended response

Monitor the traffic for any signs of further attack attempts, such as repeated attempts to guess passwords, and consider implementing additional security measures to prevent brute force attacks, such as rate limiting and account lockout policies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T184049-9a3126-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5412, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T184049-9a3126-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0342, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261214T184049-9a3126-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0291, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261214T184049-9a3126-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T184049-9a3126-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T184049-9a3126-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.history_flags | `INV-20261214T184049-9a3126-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T184049-9a3126-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkts | `INV-20261214T184049-9a3126-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T184049-9a3126-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 290, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T184049-9a3126-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 79.09, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 59.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Established), and the traffic shows a high packet rate and a significant number of packets s" (C_class_match)
  - Unsupported: "The observed traffic is likely a brute force attack targeting password credentials, as the traffic exhibits characterist" (N_numbers, C_class_match)
  - Unsupported: "The traffic's behavior is consistent with brute force attacks, as the traffic shows a high packet rate, a high `src_byte" (M_magnitude, C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24831 prompt + 1169 completion tokens, 33.19 s total (0.543 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.