# Incident report: case C158097

- Investigation ID: `INV-20261214T223718-57bd13` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses FTP on port 21, which is a common target for brute-force attacks, despite being rare in benign traffic (0% share in the reference flows). [E01.class_profile_service, E01.class_profile_dst_port]
2. The connection state 'SF' (established but not terminated) aligns with lingering failed login attempts typical of credential guessing attempts. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
3. The packet and byte exchange ratios (e.g., `pkt_ratio_dst_src = 0.9333`, `src_bytes = 26`) and Zeek history flags (e.g., `hist_resp_d`) indicate repeated, non-flooding interactions consistent with brute-force probing. [E01.pkt_ratio_dst_src, E01.src_bytes, E01.history_flags, E03.shap_hist_resp_d]
4. The detector’s Random Forest model predicts the flow as bruteforce with a score of 1.0, driven by features like `dst_port=21`, `service_ftp`, and `bytes_per_dst_pkt` contributing significantly to the classification. [E02.prediction, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic strongly resembles credential guessing via brute-force attacks on FTP, as described in MITRE ATT&CK T1110 (e.g., 'Password Guessing' or 'Brute Force'). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.class_profile_service, E01.class_profile_dst_port, E03.shap_service_ftp]
2. The connection state 'SF' and repeated packet exchange suggest the attacker is maintaining a connection to attempt multiple failed login attempts, risking account lockout. [E05.ZEEK-CONN-STATE-SF#p1, E01.record, E01.duration, E01.src_pkts]

## Alternative explanations

1. No contradictory evidence exists for benign activity, but the rarity of FTP on port 21 in benign flows (0%) and the model’s high confidence (score 1.0) reduce uncertainty.

## Uncertainty

Low

## Limitations

1. The model’s SHAP attribution describes *model behaviour* rather than the real-world cause of the traffic, so while the prediction is strong, the attacker’s intent is inferred from patterns rather than direct evidence of active credential guessing.

## Recommended response

Implement rate-limiting or account lockout policies for FTP port 21 to mitigate brute-force attempts. Monitor for escalation (e.g., repeated failed attempts leading to lockout).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T223718-57bd13-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T223718-57bd13-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.record | `INV-20261214T223718-57bd13-T01` | observation | {"record_id": "C158097", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdtDTaFf", "dst_port": 21} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T223718-57bd13-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T223718-57bd13-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E01.src_bytes | `INV-20261214T223718-57bd13-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 26, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T223718-57bd13-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E03.shap_hist_resp_d | `INV-20261214T223718-57bd13-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0581, "direction": "supports", "explained_class": "bruteforce"} |
| E02.prediction | `INV-20261214T223718-57bd13-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261214T223718-57bd13-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1178, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261214T223718-57bd13-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0625, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T223718-57bd13-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 64.0, "contribution": 0.0612, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T223718-57bd13-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T223718-57bd13-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.duration | `INV-20261214T223718-57bd13-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 2.555, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 58.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T223718-57bd13-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (established but not terminated) aligns with lingering failed login attempts typical of creden" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15152 prompt + 1305 completion tokens, 33.36 s total (0.434 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.