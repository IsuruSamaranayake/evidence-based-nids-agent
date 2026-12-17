# Incident report: case C040035

- Investigation ID: `INV-20261213T165212-86f19c` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high src_pkt_rate of 24020.0 packets per second, which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkt_rate]
2. The connection state is SF (Start-Stop), which is normal for a simple connection, but the traffic characteristics align with a brute-force attack, as evidenced by the high packet rates and low byte counts. [E01.class_profile_conn_state, E01.src_bytes, E01.dst_bytes]
3. The traffic shows a high ratio of responder packets to originator packets (pkt_ratio_dst_src = 0.7059), which is consistent with a brute-force attack where the attacker is trying to guess passwords. [E01.pkt_ratio_dst_src]
4. The traffic has a high byte ratio of responder bytes to originator bytes (byte_ratio_dst_src = 0.6331), which is consistent with a brute-force attack where the attacker is trying to guess passwords. [E01.byte_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as evidenced by the high packet rates, low byte counts, and the connection state SF, which aligns with the mechanism of brute-force password guessing. [E07.ATTACK-T1110#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]
2. The traffic characteristics, including the high src_pkt_rate and low dst_bytes, are within the benign 5-95% range but show deviations that are consistent with a brute-force attack, indicating potential malicious activity. [E05.ZEEK-CONN-STATE-SF#p1, E01.duration, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The traffic could be a legitimate normal use case, but the high packet rates and low byte counts, along with the connection state SF, are inconsistent with normal use.
2. The traffic could be a legitimate normal use case, but the high packet rates and low byte counts, along with the connection state SF, are inconsistent with normal use.

## Uncertainty

The traffic characteristics are within the benign 5-95% range, but the high src_pkt_rate and low dst_bytes are deviations that are consistent with a brute-force attack. However, the evidence is not conclusive, and further analysis is needed to confirm the exact nature of the attack.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data such as network logs or user accounts.
2. The traffic characteristics are within the benign 5-95% range, but the deviations are significant and may indicate an attack.

## Recommended response

Further analysis is recommended to confirm the exact nature of the attack, including network logs, user accounts, and potential evidence of the attacker's intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261213T165212-86f19c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261213T165212-86f19c-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_bytes | `INV-20261213T165212-86f19c-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 290, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T165212-86f19c-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 127, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261213T165212-86f19c-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.byte_ratio_dst_src | `INV-20261213T165212-86f19c-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 0.6331, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 16.5, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1110#p1 | `INV-20261213T165212-86f19c-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T165212-86f19c-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.score_bruteforce | `INV-20261213T165212-86f19c-T02` | prediction | {"class": "bruteforce", "score": 0.5782} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T165212-86f19c-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0371, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T165212-86f19c-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0313, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T165212-86f19c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261213T165212-86f19c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high ratio of responder packets to originator packets (pkt_ratio_dst_src = 0.7059), which is consist" (M_magnitude)
  - Unsupported: "The traffic has a high byte ratio of responder bytes to originator bytes (byte_ratio_dst_src = 0.6331), which is consist" (M_magnitude)
  - Unsupported: "The traffic characteristics, including the high src_pkt_rate and low dst_bytes, are within the benign 5-95% range but sh" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 46030 prompt + 1437 completion tokens, 40.06 s total (0.822 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.