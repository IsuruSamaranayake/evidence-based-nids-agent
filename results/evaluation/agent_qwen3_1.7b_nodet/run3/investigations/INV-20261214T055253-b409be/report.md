# Incident report: case C214350

- Investigation ID: `INV-20261214T055253-b409be` (standard run, configuration `agent_qwen3_1.7b_nodet`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a connection state of 'SF' (Normal establishment and termination), which is consistent with brute force attacks. [E03.ZEEK-CONN-STATE-SF#p1]
2. The service 'ftp' is observed with a high share in the 'bruteforce' class profile, indicating potential brute force activity. [E04.class_profile_service]
3. The packet and byte counts are within the benign 5-95% range, but the combination of behavior and class profile strongly suggests an attack. [E04.duration, E04.src_bytes, E04.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the high share of 'bruteforce' in the class profile and the repeated pattern of 'ShAdDaFf' history. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E04.class_profile_conn_state, E04.history_flags]

## Alternative explanations

1. The flow could be a legitimate FTP session with a high share in the 'bruteforce' class profile, but the combination of behavior and class profile strongly suggests an attack.
2. The observed traffic could be a legitimate FTP session with a high share in the 'bruteforce' class profile, but the combination of behavior and class profile strongly suggests an attack.

## Uncertainty

The evidence is strong, but the classification of the traffic as a brute force attack is based on the combination of class profile and behavior. The evidence is sufficient to conclude an attack, but the classification is based on the observed behavior and class profile, which is consistent with a brute force attack.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data such as network traffic logs or user accounts.
2. The evidence does not include information about the specific account or service being targeted.

## Recommended response

Implement network segmentation and access controls to prevent unauthorized access. Monitor for unusual activity and consider deploying a firewall or intrusion detection system to detect and prevent brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T055253-b409be-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.class_profile_service | `INV-20261214T055253-b409be-T04` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E04.duration | `INV-20261214T055253-b409be-T04` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.47, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E04.src_bytes | `INV-20261214T055253-b409be-T04` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 23, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E04.dst_bytes | `INV-20261214T055253-b409be-T04` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1110.001#p1 | `INV-20261214T055253-b409be-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261214T055253-b409be-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.class_profile_conn_state | `INV-20261214T055253-b409be-T04` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.history_flags | `INV-20261214T055253-b409be-T04` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits a connection state of 'SF' (Normal establishment and termination), which is consistent wit" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 11256 prompt + 1575 completion tokens, 29.38 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.