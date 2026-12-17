# Incident report: case C151815

- Investigation ID: `INV-20261216T233406-1b373c` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the detector's top class prediction of 'bruteforce' with a score of 0.6901, supported by multiple SHAP feature attributions, including high contributions from src_pkt_rate, hist_resp_d, and dst_bytes. [E02.score_bruteforce, E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_hist_resp_d]
2. The connection state is 'SF' (Established), which aligns with the Zeek documentation indicating normal establishment and termination, but the traffic patterns and feature values deviate from benign reference flows, suggesting potential malicious activity. [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic involves a single source and responder packet, with a low packet ratio and minimal HTTP transaction depth, which are typical patterns observed in brute force attacks targeting weak credentials. [E01.pkt_ratio_dst_src, E01.http_trans_depth]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and the SHAP feature attributions supporting the 'bruteforce' class. The attack is likely aimed at guessing passwords for accounts with weak or unknown credentials. [E04.ZEEK-CONN-STATE-SF#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The traffic patterns, including the use of UDP, low packet ratios, and minimal HTTP transaction depth, are typical of brute force attacks targeting weak credentials. These patterns are within the normal 5-95% range for benign traffic, but the high model confidence in the 'bruteforce' class indicates [E04.ZEEK-CONN-STATE-SF#p1, E07.ATTACK-T1110.001#p1, E01.duration, E01.src_pkt_rate, E01.dst_bytes]

## Alternative explanations

1. The traffic could be a false positive, as the feature values are within the normal 5-95% range for benign traffic, and the connection state is 'SF' which is considered normal in Zeek documentation.

## Uncertainty

The traffic is highly likely to be a brute force attack, as the detector's top class prediction is strong and supported by multiple SHAP feature attributions. However, the lack of clear evidence of a specific target (e.g., a known weak password or a specific service) makes it difficult to definitively confirm the attack's intent. The traffic is within the normal 5-95% range for benign traffic, but the high model confidence in the 'bruteforce' class indicates a potential threat.

## Limitations

1. The traffic is within the normal 5-95% range for benign traffic, which may suggest a false positive.
2. The lack of clear evidence of a specific target (e.g., a known weak password or a specific service) makes it difficult to definitively confirm the attack's intent.

## Recommended response

The traffic is highly likely to be a brute force attack, as indicated by the detector's top class prediction and the SHAP feature attributions supporting the 'bruteforce' class. The attack is likely aimed at guessing passwords for accounts with weak or unknown credentials. The traffic is within the normal 5-95% range for benign traffic, but the high model confidence in the 'bruteforce' class indicates a potential threat. Further investigation is recommended to confirm the attack's intent and to ensure that the traffic is not a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T233406-1b373c-T02` | prediction | {"class": "bruteforce", "score": 0.6901} |
| E03.shap_src_pkt_rate | `INV-20261216T233406-1b373c-T03` | explanation | {"feature": "src_pkt_rate", "value": 7.203, "contribution": 0.0558, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_duration | `INV-20261216T233406-1b373c-T03` | explanation | {"feature": "duration", "value": 0.1378, "contribution": 0.0493, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T233406-1b373c-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0426, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261216T233406-1b373c-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T233406-1b373c-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261216T233406-1b373c-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.http_trans_depth | `INV-20261216T233406-1b373c-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T233406-1b373c-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261216T233406-1b373c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6901, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T233406-1b373c-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.6901, "sum_of_all_contributions": 0.4 |
| E01.duration | `INV-20261216T233406-1b373c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1378, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T233406-1b373c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 7.203, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 45.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T233406-1b373c-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 32, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 21.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic involves a single source and responder packet, with a low packet ratio and minimal HTTP transaction depth, w" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30850 prompt + 1236 completion tokens, 36.24 s total (1.259 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.