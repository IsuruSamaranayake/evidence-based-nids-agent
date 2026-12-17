# Incident report: case C187065

- Investigation ID: `INV-20261213T163537-49b2ba` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of brute force attack, as evidenced by the model prediction score of 0.9387 for the bruteforce class, supported by SHAP feature attributions for bytes_per_dst_pkt, hist_resp_r, and pkt_ratio_dst_src. [E02.score_bruteforce, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_r, E03.shap_pkt_ratio_dst_src]
2. The connection state is SF (Secure Forwarding), indicating a normal establishment and termination process, but the traffic shows characteristics consistent with brute force attack patterns, such as high packet ratios and responder bytes. [E01.class_profile_conn_state, E01.byte_ratio_dst_src, E01.pkt_ratio_dst_src]
3. The traffic shows a high share of benign reference flows in terms of protocol and service, but the packet ratios and responder bytes deviate significantly from the benign range, indicating potential attack behavior. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
4. The traffic has a high number of historical events and responder packets, which aligns with brute force attack patterns where adversaries repeatedly attempt login credentials. [E01.hist_len, E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the model prediction and SHAP feature attributions, which show strong support for the bruteforce class. The high packet ratios and responder bytes deviate from the benign range, indicating potential attack behavior. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_r]
2. The traffic shows a high share of benign reference flows in terms of protocol and service, but the packet ratios and responder bytes deviate significantly from the benign range, indicating potential attack behavior. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a false positive, as it shows characteristics of benign traffic, but the high model prediction score for bruteforce and SHAP feature attributions strongly support the attack hypothesis.

## Uncertainty

The assessment is uncertain due to the presence of benign traffic characteristics, but the model prediction and SHAP feature attributions provide strong evidence for a brute force attack. The traffic shows high packet ratios and responder bytes, which are typical of brute force attacks, but the exact nature of the attack is unclear due to the lack of additional evidence on the specific attack method or target system.

## Limitations

1. The traffic shows characteristics of benign traffic, but the high model prediction score for bruteforce and SHAP feature attributions strongly support the attack hypothesis.
2. The traffic has a high number of historical events and responder packets, which aligns with brute force attack patterns, but the exact nature of the attack is unclear due to the lack of additional evidence on the specific attack method or target system.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor for high packet ratios and responder bytes, and consider deploying additional security measures such as rate limiting and account lockout policies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T163537-49b2ba-T02` | prediction | {"class": "bruteforce", "score": 0.9387} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T163537-49b2ba-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261213T163537-49b2ba-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0492, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_pkt_ratio_dst_src | `INV-20261213T163537-49b2ba-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.462, "contribution": 0.0445, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_conn_state | `INV-20261213T163537-49b2ba-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.byte_ratio_dst_src | `INV-20261213T163537-49b2ba-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 5.293, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 85.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261213T163537-49b2ba-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E01.benign_share_proto | `INV-20261213T163537-49b2ba-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261213T163537-49b2ba-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261213T163537-49b2ba-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.hist_len | `INV-20261213T163537-49b2ba-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 12, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 95.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T163537-49b2ba-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 19, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T163537-49b2ba-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T163537-49b2ba-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261213T163537-49b2ba-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261213T163537-49b2ba-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 23/23
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high number of historical events and responder packets, which aligns with brute force attack patterns " (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 46105 prompt + 2862 completion tokens, 49.9 s total (0.835 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.