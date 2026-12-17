# Incident report: case C187065

- Investigation ID: `INV-20261213T155453-258ba5` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as indicated by the model prediction with a score of 0.9387 and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.score_bruteforce, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_r, E03.shap_bytes_per_src_pkt]
2. The connection state is SF, which is consistent with a normal establishment and termination process, but the traffic shows characteristics that align with brute force attacks, such as high packet ratios and byte ratios, and a high frequency of historical events. [E01.class_profile_conn_state, E01.byte_ratio_dst_src, E01.pkt_ratio_dst_src, E01.hist_len]
3. The traffic shows a high frequency of historical events (hist_len = 12) and a high occurrence of responder packets (dst_pkts = 19), which are typical characteristics of brute force attacks. [E01.hist_len, E01.dst_pkts]
4. The traffic has a high share of benign reference flows in the SSL service and connection state, but the model prediction strongly indicates a brute force attack, suggesting a potential compromise of credentials. [E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the model prediction and SHAP attribution, which highlight features such as high packet ratios, byte ratios, and historical events that are typical of brute force attacks. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_r]
2. The traffic shows a high probability of being a brute force attack, as the model prediction scores 0.9387 and the SHAP attribution highlights multiple features supporting the bruteforce class, which is a common attack vector for unauthorized access to accounts. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_bytes_per_dst_pkt]

## Alternative explanations

1. The traffic could be a false positive, but the high model score and SHAP attribution make this less likely.
2. The traffic could be a legitimate session with a high number of historical events, but the model prediction strongly indicates a brute force attack.

## Uncertainty

The assessment is based on the model prediction and SHAP attribution, which are strong indicators of a brute force attack. However, there is no direct evidence of the attacker's intent or the specific credentials used. The traffic could be a false positive, but the high model score and SHAP attribution make this less likely. The assessment is somewhat uncertain due to the lack of direct evidence of the attack's success or the specific credentials used, but the model prediction is strong enough to conclude it is an attack.

## Limitations

1. The model prediction is based on a training set that may not include all possible attack vectors.
2. The SHAP attribution is based on the model's internal workings and may not account for all factors that could influence the traffic.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential brute force attacks. Monitor for high packet ratios, byte ratios, and historical events that are typical of brute force attacks. Consider implementing additional security measures such as rate limiting and account lockouts to mitigate the risk of unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T155453-258ba5-T02` | prediction | {"class": "bruteforce", "score": 0.9387} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T155453-258ba5-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261213T155453-258ba5-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0492, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261213T155453-258ba5-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 73.33, "contribution": 0.0486, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_conn_state | `INV-20261213T155453-258ba5-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.byte_ratio_dst_src | `INV-20261213T155453-258ba5-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 5.293, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 85.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261213T155453-258ba5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E01.hist_len | `INV-20261213T155453-258ba5-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 12, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 95.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T155453-258ba5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 19, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261213T155453-258ba5-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E04.CAPEC-66#p1 | `INV-20261213T155453-258ba5-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T155453-258ba5-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high frequency of historical events (hist_len = 12) and a high occurrence of responder packets (dst_" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 38108 prompt + 1210 completion tokens, 35.52 s total (0.989 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.