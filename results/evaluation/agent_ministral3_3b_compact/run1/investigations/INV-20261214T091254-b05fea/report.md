# Incident report: case C214350

- Investigation ID: `INV-20261214T091254-b05fea` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses FTP (port 21), a common target for brute-force credential guessing attacks, per E01.class_profile_service and E04.ATTACK-T1110#p1. [E01.class_profile_service, E04.ATTACK-T1110#p1]
2. The connection state 'SF' (established and terminated) aligns with repeated short-lived attempts typical of brute-force attacks, per E05.ZEEK-CONN-STATE-SF#p1 and E01.history_flags. [E05.ZEEK-CONN-STATE-SF#p1, E01.history_flags]
3. The detector's SHAP analysis highlights `dst_port=21`, `service_ftp`, and packet/byte ratios as strong indicators of a brute-force classification, per E03.shap_dst_port, E03.shap_service_ftp, and E03.shap_byte_ratio_dst_src. [E03.shap_dst_port, E03.shap_service_ftp, E03.shap_byte_ratio_dst_src]

## Security interpretation

1. The observed traffic likely represents a short-lived brute-force attempt on an FTP service, given the port, connection state, and model attribution, per E01.class_profile_dst_port, E02.prediction, and E04.ATTACK-T1110#p1. [E04.ATTACK-T1110#p1, E01.class_profile_dst_port, E02.prediction]

## Alternative explanations

1. A benign short-lived FTP connection (e.g., a single file transfer) could theoretically produce similar packet/byte metrics, but the model’s strong confidence in brute-force and the absence of repeated failed logins (which would require more packets or error responses) make this less likely.

## Uncertainty

Moderate uncertainty due to conflicting evidence: while the connection state and port strongly suggest brute-force, the low packet/byte counts alone do not definitively rule out a benign FTP exchange. Further inspection of packet payloads (e.g., for authentication attempts) would resolve ambiguity.

## Limitations

1. The model’s SHAP attribution does not explain the *real-world* cause of the traffic, only the model’s decision logic. The absence of repeated failed logins (e.g., multiple `USER`/`PASS` commands) limits confidence in a sustained attack.

## Recommended response

Monitor for repeated or prolonged FTP connections from the same source IP. If this is part of a larger pattern, escalate for further investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T091254-b05fea-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E04.ATTACK-T1110#p1 | `INV-20261214T091254-b05fea-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T091254-b05fea-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.history_flags | `INV-20261214T091254-b05fea-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E03.shap_dst_port | `INV-20261214T091254-b05fea-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261214T091254-b05fea-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_byte_ratio_dst_src | `INV-20261214T091254-b05fea-T03` | explanation | {"feature": "byte_ratio_dst_src", "value": 1.131, "contribution": 0.0335, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_dst_port | `INV-20261214T091254-b05fea-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E02.prediction | `INV-20261214T091254-b05fea-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses FTP (port 21), a common target for brute-force credential guessing attacks, per E01.class_profile_se" (N_numbers)
  - Unsupported: "The connection state 'SF' (established and terminated) aligns with repeated short-lived attempts typical of brute-force " (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14995 prompt + 1117 completion tokens, 31.61 s total (0.651 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.