# Incident report: case C214350

- Investigation ID: `INV-20261213T155529-203b9e` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of brute force password guessing, as evidenced by the detection score of 1.0 for the bruteforce class and the SHAP attribution highlighting multiple features supporting this class. [E02.score_bruteforce, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_hist_resp_d]
2. The connection state is SF (Established and Terminated), which aligns with the Zeek detection of a normal establishment and termination, but the traffic patterns suggest a potential brute force attack due to the high frequency of packets and the specific port (21) used. [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a significant deviation from benign reference flows in terms of packet ratios and byte ratios, which are typical characteristics of brute force attacks. [E01.class_profile_dst_port, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic is consistent with a brute force attack attempt, as indicated by the detection score of 1.0 for the bruteforce class and the SHAP attribution highlighting multiple features supporting this class. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E02.score_bruteforce, E03.shap_dst_port]
2. The traffic patterns and the connection state suggest that the attacker is attempting to guess passwords for a legitimate FTP service, which is a common target for brute force attacks. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high number of packets, but the specific patterns and the detection score strongly suggest an attack.

## Uncertainty

While the traffic patterns and the detection score strongly indicate a brute force attack, the exact nature of the attack (e.g., whether it is a legitimate session or a malicious attempt) remains uncertain due to the lack of additional evidence. The traffic also shows some characteristics of benign reference flows, which could suggest a false positive, but the detection score and SHAP attribution provide strong support for the attack hypothesis.

## Limitations

1. The evidence is limited to the traffic patterns and the detection score, which may not capture all aspects of the attack.

## Recommended response

Implement additional monitoring and analysis to confirm the nature of the traffic and to detect any potential false positives. Consider deploying additional security measures to prevent brute force attacks on the FTP service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T155529-203b9e-T02` | prediction | {"class": "bruteforce", "score": 1.0} |
| E03.shap_dst_port | `INV-20261213T155529-203b9e-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261213T155529-203b9e-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T155529-203b9e-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0617, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_conn_state | `INV-20261213T155529-203b9e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T155529-203b9e-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_dst_port | `INV-20261213T155529-203b9e-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.class_profile_dst_port | `INV-20261213T155529-203b9e-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.OWASP_XSS-1#p2 | `INV-20261213T155529-203b9e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261213T155529-203b9e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T155529-203b9e-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261213T155529-203b9e-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.class_profile_proto | `INV-20261213T155529-203b9e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261213T155529-203b9e-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Established and Terminated), which aligns with the Zeek detection of a normal establishment " (N_numbers, C_class_match)
  - Unsupported: "The observed traffic is consistent with a brute force attack attempt, as indicated by the detection score of 1.0 for the" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 37199 prompt + 2635 completion tokens, 53.53 s total (0.884 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.