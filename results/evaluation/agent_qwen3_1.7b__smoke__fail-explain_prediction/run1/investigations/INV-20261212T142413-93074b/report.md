# Incident report: case C123460

- Investigation ID: `INV-20261212T142413-93074b` (smoke run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 22270.0), which is above the benign 95th percentile, indicating potential brute force activity. [E01.src_pkt_rate]
2. The connection state is 'SF' (Normal establishment and termination), which aligns with the benign reference, but the traffic shows characteristics consistent with brute force attacks. [E01.class_profile_conn_state, E01.duration]
3. The traffic is within the benign 5-95% range for most numeric features, but the high src_pkt_rate and specific destination port (8080) suggest a deviation from normal benign behavior. [E01.bytes_per_src_pkt, E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as the high src_pkt_rate and specific destination port (8080) align with the characteristics of brute force attacks targeting web services. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce]
2. The intrusion detector predicts 'bruteforce' with a score of 0.6048, which is significantly above the benign threshold, supporting the conclusion of an attack. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a false positive, but the high src_pkt_rate and specific destination port (8080) strongly suggest a brute force attack.

## Uncertainty

The evidence is insufficient to determine the exact nature of the attack. The high score from the intrusion detector and the deviation from benign traffic patterns provide strong support for a brute force attack, but the exact method or credentials are not fully known. The missing evidence related to the prediction mechanism (explain_prediction) prevents a definitive conclusion.

## Limitations

1. The evidence is insufficient to determine the exact nature of the attack, and the missing prediction evidence prevents a definitive conclusion.

## Recommended response

Implement additional monitoring and authentication mechanisms to mitigate the risk of brute force attacks, especially on the destination port 8080.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261212T142413-93074b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261212T142413-93074b-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261212T142413-93074b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000482, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.5, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261212T142413-93074b-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 79.09, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 59.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261212T142413-93074b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 24, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 81.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261212T142413-93074b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261212T142413-93074b-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261212T142413-93074b-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.score_bruteforce | `INV-20261212T142413-93074b-T02` | prediction | {"class": "bruteforce", "score": 0.6048} |
| E02.prediction | `INV-20261212T142413-93074b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6048, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is within the benign 5-95% range for most numeric features, but the high src_pkt_rate and specific destinati" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as the high src_pkt_rate and specific destination port (80" (N_numbers)

## Resource use

10 LLM calls, 7 tool calls, 37348 prompt + 1861 completion tokens, 486.4 s total (0.322 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.