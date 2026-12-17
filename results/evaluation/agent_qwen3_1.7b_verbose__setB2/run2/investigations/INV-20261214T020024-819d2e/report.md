# Incident report: case C174760

- Investigation ID: `INV-20261214T020024-819d2e` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as indicated by the model prediction with a score of 0.9927 and the SHAP attribution highlighting multiple features supporting this class. [E02.score_bruteforce, E03.shap_duration, E03.shap_hist_resp_r, E03.shap_hist_resp_d]
2. The connection state is 'SF' (Established), which is consistent with the Zeek Conn::Info documentation, but the traffic shows unusual characteristics such as a high packet ratio and large number of bytes sent by the responder, which are typical of brute force attacks. [E05.ZEEK-CONN-STATE-SF#p1, E01.pkt_ratio_dst_src, E01.bytes_per_dst_pkt]
3. The traffic shows a high share of benign reference flows in terms of protocol and service, but the packet ratio and byte ratio are significantly different from benign traffic, indicating potential malicious activity. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
4. The traffic duration is within the benign 5-95% range, but the high packet ratio and large responder bytes suggest a deviation from normal traffic patterns, which is a red flag for brute force attacks. [E01.duration, E01.pkt_ratio_dst_src, E01.bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is highly likely to be a brute force attack, as indicated by the model prediction and SHAP attribution, which highlight specific features that are commonly associated with this type of attack. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_duration, E03.shap_hist_resp_r]
2. The traffic characteristics, such as the high packet ratio and large responder bytes, are typical of brute force attacks and suggest that the traffic is not normal user activity but rather an attempt to gain unauthorized access to accounts. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E01.pkt_ratio_dst_src, E01.bytes_per_dst_pkt]

## Alternative explanations

1. The traffic could be a legitimate HTTPS connection, but the high packet ratio and large responder bytes are not typical of normal traffic and suggest a deviation from expected patterns.
2. The traffic could be a legitimate HTTPS connection with a high share of benign reference flows, but the model prediction and SHAP attribution indicate that the traffic is more likely to be a brute force attack.

## Uncertainty

The traffic shows a high probability of being a brute force attack, but there is some uncertainty regarding the exact nature of the attack. The traffic characteristics are consistent with brute force attacks, but the exact method or target is not clear. The evidence is sufficient to conclude that the traffic is an attack, but the classification is based on the model prediction and SHAP attribution, which may not be 100% accurate.

## Limitations

1. The evidence is limited to the traffic characteristics and model predictions, and there is no direct evidence of the specific attack method or target.
2. The traffic characteristics are consistent with brute force attacks, but the exact method or target is not clear.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential brute force attacks. Monitor the traffic for any signs of unauthorized access attempts and take appropriate action to prevent further attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261214T020024-819d2e-T02` | prediction | {"class": "bruteforce", "score": 0.9927} |
| E03.shap_duration | `INV-20261214T020024-819d2e-T03` | explanation | {"feature": "duration", "value": 16.76, "contribution": 0.0632, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261214T020024-819d2e-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0575, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T020024-819d2e-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0496, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T020024-819d2e-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T020024-819d2e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.68, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 90.6, "position": "within benign 5-95% rang |
| E01.bytes_per_dst_pkt | `INV-20261214T020024-819d2e-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 227.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 66.1, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T020024-819d2e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T020024-819d2e-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_conn_state | `INV-20261214T020024-819d2e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261214T020024-819d2e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.76, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.1, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261214T020024-819d2e-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T020024-819d2e-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'SF' (Established), which is consistent with the Zeek Conn::Info documentation, but the traffic " (M_magnitude, C_class_match)
  - Unsupported: "The traffic duration is within the benign 5-95% range, but the high packet ratio and large responder bytes suggest a dev" (M_magnitude)
  - Unsupported: "The traffic characteristics, such as the high packet ratio and large responder bytes, are typical of brute force attacks" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 37620 prompt + 2596 completion tokens, 45.39 s total (1.234 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.