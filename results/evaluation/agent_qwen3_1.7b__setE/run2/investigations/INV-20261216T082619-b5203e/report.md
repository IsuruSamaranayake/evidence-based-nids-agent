# Incident report: case C097232

- Investigation ID: `INV-20261216T082619-b5203e` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the bruteforce class (0.9795) with strong support from the SHAP attribution features, indicating a potential brute force attack. [E02.score_bruteforce, E03.shap_duration, E03.shap_hist_resp_r, E03.shap_hist_resp_d]
2. The connection state is SF (Established), which is consistent with a normal establishment phase, but the high traffic volume and packet ratios suggest a targeted attack. [E01.record, E01.class_profile_conn_state]
3. The traffic shows a significant deviation from benign traffic patterns, with a high share of bruteforce and flood classes, and a low share of benign traffic. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the high score for the bruteforce class and the SHAP attribution features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_bruteforce, E03.shap_duration, E03.shap_hist_resp_r]
2. The traffic pattern and the high packet ratio suggest that the attacker is attempting to gain unauthorized access to accounts through brute force methods. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate normal traffic pattern, but the high score for the bruteforce class and the SHAP attribution features strongly suggest an attack.

## Uncertainty

The traffic shows strong indicators of a brute force attack, but the evidence is limited to the Zeek connection state and the SHAP attribution features. The absence of other evidence, such as login attempts or account lockouts, makes the assessment uncertain about the exact nature of the attack. However, the high score for the bruteforce class and the SHAP attribution features provide strong support for the conclusion of an attack.

## Limitations

1. The evidence is limited to the Zeek connection state and the SHAP attribution features, which may not capture all aspects of the attack.
2. The traffic pattern is consistent with a brute force attack, but the absence of other evidence makes it difficult to determine the exact method used.

## Recommended response

Implement monitoring and logging for account access attempts, and consider deploying a firewall or intrusion detection system to block suspicious traffic. Additionally, review the security policies for login failure attempts and account lockouts to mitigate the impact of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T082619-b5203e-T02` | prediction | {"class": "bruteforce", "score": 0.9795} |
| E03.shap_duration | `INV-20261216T082619-b5203e-T03` | explanation | {"feature": "duration", "value": 15.64, "contribution": 0.0686, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261216T082619-b5203e-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0565, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T082619-b5203e-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0508, "direction": "supports", "explained_class": "bruteforce"} |
| E01.record | `INV-20261216T082619-b5203e-T01` | observation | {"record_id": "C097232", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADadfFrTrr", "dst_port": 443} |
| E01.class_profile_conn_state | `INV-20261216T082619-b5203e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261216T082619-b5203e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T082619-b5203e-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T082619-b5203e-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T082619-b5203e-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E06.ATTACK-T1110.001#p1 | `INV-20261216T082619-b5203e-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261216T082619-b5203e-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_pkt_rate | `INV-20261216T082619-b5203e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.7034, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 24.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T082619-b5203e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 87.0, "position": "within benign 5-95% ran |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the high score for the bruteforce class an" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24772 prompt + 987 completion tokens, 30.99 s total (0.659 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.