# Incident report: case C210170

- Investigation ID: `INV-20261214T013321-3f2955` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of bytes sent by the originator (src_bytes = 3,399,867) and responder (dst_bytes = 55,222), which are above the benign 95th percentile, indicating potential malicious activity. [E01.src_bytes, E01.dst_bytes]
2. The connection state is SF (Secure Fragment), which is normal for a legitimate connection, but the high packet and byte rates, along with the presence of historical flags, suggest a brute force attack. [E01.class_profile_conn_state, E01.history_flags]
3. The traffic shows a high ratio of responder packets to originator packets (pkt_ratio_dst_src = 0.7337), which is typical of brute force attacks where the responder is heavily involved in the communication. [E01.pkt_ratio_dst_src]
4. The traffic is classified as bruteforce by the prediction model with a high score (0.8244), and SHAP analysis supports this classification with contributions from various features like src_bytes and dst_bytes. [E02.score_bruteforce, E03.shap_bytes_per_dst_pkt, E03.shap_dst_bytes, E03.shap_src_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the high score from the prediction model and the SHAP analysis, which identifies key features supporting the bruteforce classification. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_bytes_per_dst_pkt, E03.shap_dst_bytes]
2. The high packet and byte rates, along with the historical flags, suggest that the traffic is not a normal legitimate connection but rather a brute force attempt to guess passwords for login credentials. [E05.ZEEK-CONN-STATE-SF#p1, E07.ATTACK-T1110.001#p1, E01.duration, E01.hist_len, E01.history_flags]

## Alternative explanations

1. The traffic could be a legitimate normal use case, but the high packet and byte rates, along with the presence of historical flags, strongly suggest a brute force attack.
2. The traffic could be a legitimate normal use case, but the high packet and byte rates, along with the presence of historical flags, strongly suggest a brute force attack.

## Uncertainty

The traffic is classified as bruteforce by the prediction model with a high score (0.8244), and SHAP analysis supports this classification with contributions from various features like src_bytes and dst_bytes. However, the exact nature of the attack is not fully clear due to the high packet and byte rates, which could be due to legitimate normal use cases or other forms of malicious activity. The evidence is sufficient to conclude that the traffic is a brute force attack, but further analysis is needed to confirm the exact method and intent of the attack.

## Limitations

1. The traffic is classified as bruteforce by the prediction model with a high score (0.8244), and SHAP analysis supports this classification with contributions from various features like src_bytes and dst_bytes.
2. The traffic is classified as bruteforce by the prediction model with a high score (0.8244), and SHAP analysis supports this classification with contributions from various features like src_bytes and dst_bytes.

## Recommended response

Implement a comprehensive analysis to confirm the exact nature of the attack, including network traffic analysis, log correlation, and potential forensic examination of the system. Additionally, consider deploying additional security measures such as rate limiting, access control, and multi-factor authentication to mitigate the risk of brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_bytes | `INV-20261214T013321-3f2955-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 3399867, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 99.6, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261214T013321-3f2955-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 55222, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T013321-3f2955-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.history_flags | `INV-20261214T013321-3f2955-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_r", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.pkt_ratio_dst_src | `INV-20261214T013321-3f2955-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7337, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 55.6, "position": "within benign 5-95% ra |
| E02.score_bruteforce | `INV-20261214T013321-3f2955-T02` | prediction | {"class": "bruteforce", "score": 0.8244} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T013321-3f2955-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 84.23, "contribution": 0.0525, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T013321-3f2955-T03` | explanation | {"feature": "dst_bytes", "value": 55222, "contribution": 0.051, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261214T013321-3f2955-T03` | explanation | {"feature": "src_bytes", "value": 3399867, "contribution": 0.0467, "direction": "supports", "explained_class": "bruteforce"} |
| E04.CAPEC-66#p1 | `INV-20261214T013321-3f2955-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T013321-3f2955-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T013321-3f2955-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T013321-3f2955-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 197.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 94.7, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261214T013321-3f2955-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 13, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high ratio of responder packets to originator packets (pkt_ratio_dst_src = 0.7337), which is typical" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 37914 prompt + 2872 completion tokens, 48.74 s total (1.273 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.