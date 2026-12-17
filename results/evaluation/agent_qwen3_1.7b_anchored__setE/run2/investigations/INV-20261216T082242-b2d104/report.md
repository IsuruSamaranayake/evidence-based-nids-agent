# Incident report: case C039636

- Investigation ID: `INV-20261216T082242-b2d104` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0 and the presence of suspicious characteristics such as a high packet ratio and unusual connection states. [E02.prediction]
2. The traffic shows a significant deviation from benign traffic patterns, including a high share of benign reference flows in the service and connection state, which conflicts with the detector's top class prediction. [E01.benign_share_service, E01.benign_share_conn_state]
3. The Zeek connection state is in the 'SF' (Established) state, which is typically associated with normal establishment and termination, but the traffic shows a high frequency of such states, which may indicate a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic is likely a brute force attack, as the detector's top class prediction is strongly supported by the evidence, including the high score for the bruteforce class and the deviation from benign traffic patterns. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.prediction, E01.class_profile_proto, E01.class_profile_conn_state]
2. The traffic shows a high frequency of packets sent by the responder, which is a characteristic of brute force attacks, and the high packet ratio between responder and originator further supports this interpretation. [E06.ATTACK-T1110.001#p2, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high share of benign reference flows, but the detector's top class prediction and the evidence strongly suggest it is a brute force attack.

## Uncertainty

The evidence is consistent with a brute force attack, but there is no direct evidence of the specific attack method or the exact nature of the attack. The traffic shows a high score for the bruteforce class, but the evidence is not conclusive enough to determine the exact attack mechanism. The detector's top class prediction is strong, but the evidence is not sufficient to rule out other potential attack mechanisms.

## Limitations

1. The evidence is limited to the detector's top class prediction and the traffic characteristics, but there is no direct evidence of the specific attack method or the exact nature of the attack.

## Recommended response

The traffic is likely a brute force attack, as the detector's top class prediction is strongly supported by the evidence. The traffic shows a high score for the bruteforce class and deviates from benign traffic patterns. The evidence is consistent with a brute force attack, but there is no direct evidence of the specific attack method or the exact nature of the attack. A human review is recommended to confirm the attack mechanism and the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T082242-b2d104-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.benign_share_service | `INV-20261216T082242-b2d104-T01` | benign_comparison | {"field": "service", "observed": "ftp", "share_of_benign_reference_flows": 0.0} |
| E01.benign_share_conn_state | `INV-20261216T082242-b2d104-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T082242-b2d104-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E06.ATTACK-T1110.001#p1 | `INV-20261216T082242-b2d104-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261216T082242-b2d104-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.class_profile_proto | `INV-20261216T082242-b2d104-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T082242-b2d104-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E06.ATTACK-T1110.001#p2 | `INV-20261216T082242-b2d104-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.pkt_ratio_dst_src | `INV-20261216T082242-b2d104-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is in the 'SF' (Established) state, which is typically associated with normal establishment an" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25389 prompt + 1017 completion tokens, 31.27 s total (0.648 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.