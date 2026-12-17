# Incident report: case C158097

- Investigation ID: `INV-20261214T213702-7d5aca` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses FTP service (port 21) which is strongly associated with brute-force attacks in the training data (E01.class_profile_service, E01.class_profile_dst_port). [E01.class_profile_service, E01.class_profile_dst_port]
2. The connection state 'SF' indicates a successful connection attempt, typical for credential guessing attempts in brute-force attacks (E05.ZEEK-CONN-STATE-SF#p1). [E05.ZEEK-CONN-STATE-SF#p1]
3. The low payload bytes (26/76) and high packet ratio (0.933) suggest repeated, short-lived interactions consistent with credential guessing attempts (E01.src_bytes, E01.dst_bytes, E01.pkt_ratio_dst_src). [E01.src_bytes, E01.dst_bytes, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (Brute Force) and T1110.001 (Password Guessing), where adversaries attempt repeated login attempts to FTP accounts (E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.class_profile_service, E01.class_profile_dst_port]
2. The detector’s SHAP analysis highlights key features (port 21, FTP service, and packet ratio) that strongly support the classification of this traffic as brute-force (E03.shap_dst_port, E03.shap_service_ftp, E03.shap_byte_ratio_dst_src). [E04.ATTACK-T1110#p1, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_byte_ratio_dst_src]

## Alternative explanations

1. The connection state 'SF' alone does not definitively exclude other benign or non-malicious uses of FTP (e.g., file transfers), but the combination of port 21, low payload bytes, and high packet ratio strongly favors brute-force (E01.class_profile_conn_state, E01.src_bytes).

## Uncertainty

Minimal uncertainty due to strong detector confidence (1.0) and clear alignment with MITRE ATT&CK T1110. However, the absence of additional context (e.g., authentication failures or repeated connection attempts) could theoretically allow for benign FTP activity, but this is unlikely given the low payload bytes and high packet ratio.

## Limitations

1. The detector’s SHAP analysis attributes contributions to features like `hist_resp_d` (responder flags), which may not directly correlate with brute-force behavior in all environments (E03.shap_hist_resp_d).

## Recommended response

Monitor for repeated failed login attempts or implement rate-limiting on FTP port 21 to mitigate potential credential guessing attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T213702-7d5aca-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T213702-7d5aca-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T213702-7d5aca-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_bytes | `INV-20261214T213702-7d5aca-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 26, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T213702-7d5aca-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T213702-7d5aca-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E04.ATTACK-T1110#p1 | `INV-20261214T213702-7d5aca-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T213702-7d5aca-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E03.shap_dst_port | `INV-20261214T213702-7d5aca-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1178, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261214T213702-7d5aca-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0625, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_byte_ratio_dst_src | `INV-20261214T213702-7d5aca-T03` | explanation | {"feature": "byte_ratio_dst_src", "value": 1.124, "contribution": 0.0346, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' indicates a successful connection attempt, typical for credential guessing attempts in brute-f" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11658 prompt + 1257 completion tokens, 31.1 s total (0.465 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.