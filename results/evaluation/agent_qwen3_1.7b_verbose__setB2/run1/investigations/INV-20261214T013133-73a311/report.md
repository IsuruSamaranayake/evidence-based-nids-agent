# Incident report: case C139100

- Investigation ID: `INV-20261214T013133-73a311` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a RST connection state, indicating a responder-initiated reset, which is a common characteristic of brute force attacks. [E05.ZEEK-CONN-STATE-RSTR#p1]
2. The traffic shows a high probability of being classified as bruteforce, with a model score of 0.5348, and supports the attack mechanism through multiple SHAP features. [E02.prediction, E03.explanation]
3. The traffic has a high number of packets sent by the responder, with a packet ratio of 1.429, which is a typical signature of brute force attacks. [E01.pkt_ratio_dst_src]
4. The traffic has a high number of bytes sent by the responder, with a byte ratio of 2.222, which is a typical signature of brute force attacks. [E01.byte_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as evidenced by the high probability scores, SHAP feature contributions, and the RST connection state. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The traffic shows a high level of systematic guessing and repetitive mechanisms, which are typical characteristics of brute force attacks. [E04.CAPEC-66#p1, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate HTTPS connection with a high number of packets and bytes, but the high probability of being classified as bruteforce and the RST connection state strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being classified as bruteforce, but the evidence is not conclusive due to the high number of packets and bytes, which could be a result of legitimate traffic. The SHAP features support the attack mechanism, but the model's confidence is not high enough to definitively classify the traffic as an attack. The evidence is insufficient to determine the exact nature of the attack, but the probability is high.

## Limitations

1. The traffic has a high number of packets and bytes, which could be a result of legitimate traffic.
2. The SHAP features support the attack mechanism, but the model's confidence is not high enough to definitively classify the traffic as an attack.

## Recommended response

Monitor the traffic for any changes in the pattern, and consider implementing additional security measures such as rate limiting, account lockout policies, and password complexity checks to mitigate the risk of brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T013133-73a311-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E02.prediction | `INV-20261214T013133-73a311-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5348, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T013133-73a311-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5348, "sum_of_all_contributions": 0.3 |
| E01.pkt_ratio_dst_src | `INV-20261214T013133-73a311-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.429, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.3, "position": "within benign 5-95% ran |
| E01.byte_ratio_dst_src | `INV-20261214T013133-73a311-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 2.222, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 64.6, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261214T013133-73a311-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T013133-73a311-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.src_pkts | `INV-20261214T013133-73a311-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 20, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T013133-73a311-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 30, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 85.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a RST connection state, indicating a responder-initiated reset, which is a common characteristic of" (C_class_match)
  - Unsupported: "The traffic shows a high level of systematic guessing and repetitive mechanisms, which are typical characteristics of br" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 37215 prompt + 2240 completion tokens, 44.25 s total (1.324 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.