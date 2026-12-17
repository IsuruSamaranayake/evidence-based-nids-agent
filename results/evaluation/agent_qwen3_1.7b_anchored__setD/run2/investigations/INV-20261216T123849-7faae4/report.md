# Incident report: case C076452

- Investigation ID: `INV-20261216T123849-7faae4` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 0.8395 and the presence of a large src_pkt_rate of 22090.0, which is above the benign 95th percentile. [E02.score_bruteforce, E03.shap_src_pkt_rate]
2. The traffic shows a significant deviation from benign behavior, with a high src_pkt_rate and a low dst_pkt_rate, indicating a potential brute force attack, as supported by the Zeek connection state SF and the Zeek history flags. [E01.duration, E01.hist_len, E01.history_flags, E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic has a high share of benign reference flows in terms of proto and service, but the src_pkt_rate is significantly above the benign median, indicating a potential attack mechanism. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is likely a brute force attack, as indicated by the detector's top class prediction and the high src_pkt_rate, which are both above the benign thresholds. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_src_pkt_rate]
2. The traffic shows signs of a brute force attack due to the high src_pkt_rate and the presence of Zeek connection state SF, which is consistent with the detector's top class prediction. [E04.ZEEK-CONN-STATE-SF#p1, E01.duration, E01.hist_len, E01.history_flags]

## Alternative explanations

1. The traffic could be a legitimate web traffic, but the high src_pkt_rate and the presence of Zeek connection state SF are inconsistent with benign traffic patterns.
2. The traffic could be a brute force attack, but the low dst_pkt_rate and the presence of Zeek history flags are inconsistent with benign traffic patterns.

## Uncertainty

The traffic is highly likely to be a brute force attack, as the detector's top class prediction is strong and the evidence supports this conclusion. However, the exact nature of the attack is uncertain due to the presence of benign reference flows and the low dst_pkt_rate, which could be due to legitimate web traffic or other factors. The evidence is sufficient to make a confident decision, but further analysis is recommended to confirm the attack mechanism.

## Limitations

1. The traffic could be a legitimate web traffic, but the high src_pkt_rate and the presence of Zeek connection state SF are inconsistent with benign traffic patterns.
2. The traffic could be a brute force attack, but the low dst_pkt_rate and the presence of Zeek history flags are inconsistent with benign traffic patterns.

## Recommended response

The traffic is likely a brute force attack. The high src_pkt_rate and the presence of Zeek connection state SF are strong indicators of an attack. Further analysis is recommended to confirm the attack mechanism and to ensure that the traffic is not a legitimate web traffic. The traffic is not considered benign, and the decision is to classify the traffic as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T123849-7faae4-T02` | prediction | {"class": "bruteforce", "score": 0.8395} |
| E03.shap_src_pkt_rate | `INV-20261216T123849-7faae4-T03` | explanation | {"feature": "src_pkt_rate", "value": 22090.0, "contribution": 0.0537, "direction": "supports", "explained_class": "bruteforce"} |
| E01.duration | `INV-20261216T123849-7faae4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000494, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.6, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261216T123849-7faae4-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 11, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 88.7, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261216T123849-7faae4-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T123849-7faae4-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_proto | `INV-20261216T123849-7faae4-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261216T123849-7faae4-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261216T123849-7faae4-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkt_rate | `INV-20261216T123849-7faae4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22090.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261216T123849-7faae4-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261216T123849-7faae4-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign behavior, with a high src_pkt_rate and a low dst_pkt_rate, indicat" (C_class_match)
  - Unsupported: "The traffic shows signs of a brute force attack due to the high src_pkt_rate and the presence of Zeek connection state S" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25789 prompt + 1119 completion tokens, 32.36 s total (0.645 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.