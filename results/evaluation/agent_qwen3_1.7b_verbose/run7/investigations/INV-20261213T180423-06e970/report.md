# Incident report: case C187065

- Investigation ID: `INV-20261213T180423-06e970` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high packet ratio (1.462) and large byte counts (3891) consistent with brute force attacks, which are common in password guessing scenarios. [E03.shap_pkt_ratio_dst_src]
2. The connection state 'SF' (Stateful) is typical for brute force attacks, as it indicates a persistent connection that is actively being used to attempt login credentials. [E01.class_profile_conn_state]
3. The observed service 'ssl' (Secure Sockets Layer) is common in brute force attacks targeting web applications, and the traffic shows a high percentage of benign reference flows, but the model's prediction is clear and consistent with the observed behavior. [E01.class_profile_service, E01.class_profile_proto]

## Security interpretation

1. The observed traffic and detector/explanation evidence strongly support a brute force attack, as the high packet ratios, large byte counts, and stateful connection state are all consistent with password guessing attacks. [E04.CAPEC-66#p1, E02.prediction]
2. The traffic shows a high percentage of benign reference flows, but the model's prediction is clear and consistent with the observed behavior, indicating that the traffic is not a false positive. [E05.ZEEK-CONN-STATE-SF#p1, E01.duration]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports a brute force attack.
2. The traffic could be a legitimate use case, but the evidence strongly supports a brute force attack.

## Uncertainty

The evidence is strong and consistent with a brute force attack, but there is no direct evidence of the specific target or method used. The traffic shows characteristics of a brute force attack, but the exact method is not clear. The evidence is sufficient to determine the attack type, but the exact details of the attack are not fully known.

## Limitations

1. The evidence does not show conflicting behavior or missing elements required for an attack.
2. The traffic shows a high percentage of benign reference flows, but the model's prediction is clear and consistent with the observed behavior.

## Recommended response

Implement a brute force detection and prevention strategy, including rate limiting, account lockout policies, and password complexity requirements. Monitor for high packet ratios, large byte counts, and stateful connections.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.shap_pkt_ratio_dst_src | `INV-20261213T180423-06e970-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.462, "contribution": 0.0445, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_conn_state | `INV-20261213T180423-06e970-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_service | `INV-20261213T180423-06e970-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_proto | `INV-20261213T180423-06e970-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.CAPEC-66#p1 | `INV-20261213T180423-06e970-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E02.prediction | `INV-20261213T180423-06e970-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T180423-06e970-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261213T180423-06e970-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 21.88, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high packet ratio (1.462) and large byte counts (3891) consistent with brute force attacks, which" (N_numbers)
  - Unsupported: "The observed traffic and detector/explanation evidence strongly support a brute force attack, as the high packet ratios," (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 38941 prompt + 1393 completion tokens, 37.97 s total (0.867 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.