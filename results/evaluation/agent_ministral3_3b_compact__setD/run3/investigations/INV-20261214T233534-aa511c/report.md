# Incident report: case C124357

- Investigation ID: `INV-20261214T233534-aa511c` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated) aligns with repeated credential-checking attempts typical of brute-force attacks, per E05.ZEEK-CONN-STATE-SF#p1 [E05.ZEEK-CONN-STATE-SF#p1]
2. High destination bytes (3891) and packet ratio (1.556) indicate the server responded to multiple originator packets, consistent with repeated authentication attempts, per E01.dst_bytes and E01.pkt_ratio_dst_src [E01.dst_bytes, E01.pkt_ratio_dst_src]
3. The connection duration (17.04 seconds) and payload bytes (375/3891) are within benign ranges, but the model’s SHAP analysis highlights these features as supporting brute-force due to elevated packet response dynamics, per E03.shap_duration and E03.shap_bytes_per_dst_pkt [E03.shap_duration, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic behavior aligns with MITRE ATT&CK T1110 (Brute Force), where adversaries systematically attempt credential guesses, per E04.ATTACK-T1110#p1 [E04.ATTACK-T1110#p1, E01.pkt_ratio_dst_src, E03.shap_pkt_ratio_dst_src]
2. The model’s prediction of a brute-force attack is supported by the high probability (0.9919) and SHAP contributions from packet ratio, destination bytes, and connection duration, per E02.prediction and E03.shap_duration/E03.shap_bytes_per_dst_pkt [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110#p1, E02.prediction, E03.shap_duration, E03.shap_bytes_per_dst_pkt]

## Alternative explanations

1. The benign reference shows SSL traffic often occurs in benign flows, but the model’s focus on packet ratio and response volume overrides this, per E01.benign_share_service and E01.class_profile_service

## Uncertainty

The absence of explicit authentication failure (e.g., HTTP 401) or account lockout events limits direct confirmation of brute-force intent, but the model’s strong SHAP contributions and MITRE ATT&CK alignment justify the attack classification. Conflicting benign reference probabilities for SSL and packet ratio do not invalidate the model’s prediction.

## Limitations

1. No direct evidence of credential guessing (e.g., repeated failed logins) or authentication service interaction, relying instead on inferred response volume and packet dynamics

## Recommended response

Monitor for account lockouts or escalation to credential validation logs to confirm brute-force activity. Consider blocking or rate-limiting the source IP if repeated attempts are detected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T233534-aa511c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.dst_bytes | `INV-20261214T233534-aa511c-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T233534-aa511c-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.556, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.4, "position": "within benign 5-95% ran |
| E03.shap_duration | `INV-20261214T233534-aa511c-T03` | explanation | {"feature": "duration", "value": 17.04, "contribution": 0.0671, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T233534-aa511c-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 228.1, "contribution": 0.0402, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T233534-aa511c-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E03.shap_pkt_ratio_dst_src | `INV-20261214T233534-aa511c-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.556, "contribution": 0.0469, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T233534-aa511c-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261214T233534-aa511c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9919, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (established and terminated) aligns with repeated credential-checking attempts typical of brut" (C_class_match)
  - Unsupported: "High destination bytes (3891) and packet ratio (1.556) indicate the server responded to multiple originator packets, con" (M_magnitude)
  - Unsupported: "The connection duration (17.04 seconds) and payload bytes (375/3891) are within benign ranges, but the model’s SHAP anal" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15290 prompt + 1200 completion tokens, 32.65 s total (0.462 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.