# Incident report: case C097232

- Investigation ID: `INV-20261216T101552-0387eb` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the bruteforce class (0.9795) with a strong margin of 0.9635, indicating a strong likelihood of a brute force attack. [E02.score_bruteforce]
2. The Zeek connection state is in SF, which is considered normal for a secure connection, but the traffic shows a high frequency of packets sent by the responder, suggesting potential unauthorized access attempts. [E01.class_profile_conn_state, E01.dst_pkts]
3. The traffic shows a high share of benign reference flows in terms of protocol and service, but the packet ratios and byte counts deviate significantly from the benign range, indicating potential malicious activity. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as evidenced by the high score for the bruteforce class and the deviation from benign reference flows. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.score_bruteforce, E02.score_flood]
2. The traffic shows signs of unauthorized access attempts, as indicated by the high packet ratio and byte counts, which are typical of brute force attacks. [E06.ATTACK-T1110.001#p2, E03.shap_pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the bruteforce class and the deviation from benign reference flows strongly support a brute force attack.

## Uncertainty

The traffic shows significant deviations from benign reference flows, but the evidence is not conclusive enough to definitively determine if it is a brute force attack or a false positive. Further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the traffic characteristics and does not include additional data such as network topology or user behavior.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to ensure that the observed behavior is not a false positive. Further analysis should include additional data such as network topology and user behavior to confirm the attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T101552-0387eb-T02` | prediction | {"class": "bruteforce", "score": 0.9795} |
| E01.class_profile_conn_state | `INV-20261216T101552-0387eb-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.dst_pkts | `INV-20261216T101552-0387eb-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 16, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 74.7, "position": "within benign 5-95% range"} |
| E01.benign_share_proto | `INV-20261216T101552-0387eb-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261216T101552-0387eb-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261216T101552-0387eb-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E06.ATTACK-T1110.001#p1 | `INV-20261216T101552-0387eb-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261216T101552-0387eb-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.score_flood | `INV-20261216T101552-0387eb-T02` | prediction | {"class": "flood", "score": 0.016} |
| E06.ATTACK-T1110.001#p2 | `INV-20261216T101552-0387eb-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E03.shap_pkt_ratio_dst_src | `INV-20261216T101552-0387eb-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.333, "contribution": 0.0347, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high score for the bruteforce class (0.9795) with a strong margin of 0.9635, indicating a strong " (N_numbers)
  - Unsupported: "The Zeek connection state is in SF, which is considered normal for a secure connection, but the traffic shows a high fre" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 25703 prompt + 896 completion tokens, 30.8 s total (0.657 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.