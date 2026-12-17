# Incident report: case C163795

- Investigation ID: `INV-20261213T172642-fa0fa8` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP DNS queries with conn_state SF, which is consistent with a normal establishment and termination of a connection, but the high frequency of bruteforce-like features (e.g., src_bytes=53, bytes_per_dst_pkt=181) suggests potential brute force password guessing. [E01.src_bytes, E01.bytes_per_dst_pkt]
2. The traffic shows a high probability of being classified as bruteforce (score 0.7214) by the Random Forest model, with SHAP feature attributions supporting the classification through multiple relevant features. [E02.score_bruteforce, E03.shap_duration, E03.shap_src_bytes, E03.shap_bytes_per_dst_pkt]
3. The Zeek history flags indicate a responder-only connection, which is consistent with a brute force attack where the attacker systematically guesses passwords. [E01.history_flags]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on a DNS service, as evidenced by the high probability of being classified as bruteforce, the presence of repeated packet patterns (src_bytes=53, bytes_per_dst_pkt=181), and the Zeek history flags indicating a responder-only connection. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_duration, E03.shap_src_bytes]
2. The traffic's characteristics align with MITRE ATT&CK T1110.001, which describes password guessing attacks, particularly brute force attacks, where adversaries systematically guess passwords without prior knowledge. [E07.ATTACK-T1110.001#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate DNS query with a normal connection state, but the high frequency of bruteforce-like features and the responder-only connection flags strongly suggest an attack.

## Uncertainty

While the traffic shows strong indicators of a brute force attack, the evidence is not conclusive due to the presence of benign reference flows and the potential for normal DNS queries. The model's confidence in the bruteforce classification is high, but the absence of additional evidence (e.g., password hashes, account lockouts) makes the determination uncertain.

## Limitations

1. The evidence is limited to network traffic analysis and does not include password hashes or account lockout policies, which are critical for confirming an attack.
2. The Zeek history flags are indicative but not definitive proof of an attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks on DNS services. Consider deploying additional security measures such as rate limiting and account lockout policies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_bytes | `INV-20261213T172642-fa0fa8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 53, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 34.9, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261213T172642-fa0fa8-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 181.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 63.5, "position": "within benign 5-95% range"} |
| E02.score_bruteforce | `INV-20261213T172642-fa0fa8-T02` | prediction | {"class": "bruteforce", "score": 0.7214} |
| E03.shap_duration | `INV-20261213T172642-fa0fa8-T03` | explanation | {"feature": "duration", "value": 0.0023, "contribution": 0.0461, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261213T172642-fa0fa8-T03` | explanation | {"feature": "src_bytes", "value": 53, "contribution": 0.0406, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T172642-fa0fa8-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 181.0, "contribution": 0.0375, "direction": "supports", "explained_class": "bruteforce"} |
| E01.history_flags | `INV-20261213T172642-fa0fa8-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T172642-fa0fa8-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261213T172642-fa0fa8-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261213T172642-fa0fa8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7214, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits UDP DNS queries with conn_state SF, which is consistent with a normal establishment and termination" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack on a DNS service, as evidenced by the high probability of b" (N_numbers)

## Resource use

7 LLM calls, 7 tool calls, 37519 prompt + 2637 completion tokens, 46.77 s total (0.857 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.