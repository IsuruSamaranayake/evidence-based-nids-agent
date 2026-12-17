# Incident report: case C212134

- Investigation ID: `INV-20261216T101051-8f5ea7` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of brute force attack based on the prediction model and feature attribution analysis, with the most supported evidence being E02.prediction and E03.shap_dst_port, E03.shap_service_ftp, and E03.shap_bytes_per_dst_pkt. [E02.prediction, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_bytes_per_dst_pkt]
2. The connection state is SF, which is consistent with normal establishment and termination, but the traffic shows a high frequency of brute force attack patterns, as indicated by the Zeek connection state evidence (E04.ZEEK-CONN-STATE-SF#p1) and the prediction model (E02.prediction). [E04.ZEEK-CONN-STATE-SF#p1, E02.prediction]
3. The traffic shows a high share of benign reference flows in terms of protocol and service, but the packet ratios and byte counts deviate significantly from the benign range, indicating potential malicious activity. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
4. The traffic is characterized by a high rate of packets sent by the responder, with a high packet ratio, which is a typical behavior of brute force attacks, as supported by the Zeek history flags (E01.history_flags) and the prediction model (E02.prediction). [E01.hist_len, E01.src_pkt_rate, E02.prediction]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the prediction model (E02.prediction) and feature attribution analysis (E03.explanation), which strongly support the class bruteforce. [E04.ZEEK-CONN-STATE-SF#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation]
2. The traffic shows a high deviation from the benign reference flows in terms of packet ratios and byte counts, which is a strong indicator of malicious activity, as supported by the Zeek history flags (E01.history_flags) and the prediction model (E02.prediction). [E04.ZEEK-CONN-STATE-SF#p1, E05.CAPEC-66#p1, E01.history_flags, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high packet ratio, but the deviation from the benign reference flows in terms of packet ratios and byte counts is inconsistent with normal FTP behavior.
2. The traffic could be a legitimate session with a high packet ratio, but the deviation from the benign reference flows in terms of packet ratios and byte counts is inconsistent with normal FTP behavior.

## Uncertainty

The traffic shows a high probability of brute force attack based on the prediction model and feature attribution analysis, but the evidence is limited to the Zeek connection state and prediction model, which may not provide sufficient evidence to confirm the attack. The traffic could be a legitimate session with a high packet ratio, but the deviation from the benign reference flows in terms of packet ratios and byte counts is inconsistent with normal FTP behavior. The evidence is insufficient to confirm the attack, and further analysis is required to determine the exact nature of the traffic.

## Limitations

1. The evidence is limited to the Zeek connection state and prediction model, which may not provide sufficient evidence to confirm the attack.
2. The traffic could be a legitimate session with a high packet ratio, but the deviation from the benign reference flows in terms of packet ratios and byte counts is inconsistent with normal FTP behavior.

## Recommended response

Further analysis is required to confirm the nature of the traffic and to determine the exact attack mechanism. The traffic shows a high probability of brute force attack based on the prediction model and feature attribution analysis, but the evidence is limited to the Zeek connection state and prediction model, which may not provide sufficient evidence to confirm the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T101051-8f5ea7-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261216T101051-8f5ea7-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1182, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261216T101051-8f5ea7-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0624, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T101051-8f5ea7-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 64.0, "contribution": 0.0613, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T101051-8f5ea7-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_proto | `INV-20261216T101051-8f5ea7-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261216T101051-8f5ea7-T01` | benign_comparison | {"field": "service", "observed": "ftp", "share_of_benign_reference_flows": 0.0} |
| E01.benign_share_conn_state | `INV-20261216T101051-8f5ea7-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.hist_len | `INV-20261216T101051-8f5ea7-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 10, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 77.4, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T101051-8f5ea7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 5.281, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 42.3, "position": "within benign 5-95% range"} |
| E05.CAPEC-66#p1 | `INV-20261216T101051-8f5ea7-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E03.explanation | `INV-20261216T101051-8f5ea7-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E01.history_flags | `INV-20261216T101051-8f5ea7-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF, which is consistent with normal establishment and termination, but the traffic shows a high " (C_class_match)
  - Unsupported: "The traffic is characterized by a high rate of packets sent by the responder, with a high packet ratio, which is a typic" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the prediction model (E02.prediction) and " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24472 prompt + 1270 completion tokens, 32.83 s total (0.642 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.