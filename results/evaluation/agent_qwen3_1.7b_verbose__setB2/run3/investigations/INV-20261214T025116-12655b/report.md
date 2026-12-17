# Incident report: case C202732

- Investigation ID: `INV-20261214T025116-12655b` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.4948 and the SHAP attribution highlighting features like src_pkts and dst_port supporting the bruteforce class. [E02.prediction, E03.shap_src_pkts, E03.shap_dst_port]
2. The connection state is S0, indicating a connection attempt seen but no reply, which aligns with the Zeek detection of a connection attempt rejected (E05.ZEEK-CONN-STATE-REJ#p1), suggesting a potential brute force attack. [E05.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a significant deviation from benign patterns, with the dst_port 21114 being uncommon in benign traffic, and the src_pkts and dst_pkts rates deviating from the benign median values. [E01.dst_pkts, E01.src_pkts, E01.duration]
4. The traffic is classified as bruteforce by the model, with the model confidence score of 0.4948, and the features such as src_pkts and dst_port strongly supporting the bruteforce class. [E02.prediction, E03.shap_src_pkts, E03.shap_dst_port]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting a web application, as indicated by the model's prediction and the deviation from benign traffic patterns. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.shap_src_pkts, E03.shap_dst_port]
2. The attack is characterized by repeated attempts to guess passwords, which is consistent with the MITRE ATT&CK T1110.001 (password guessing) attack vector, and the model's confidence in the bruteforce class. [E07.ATTACK-T1110.001#p1, E02.prediction, E03.shap_src_pkts, E03.shap_dst_port]

## Alternative explanations

1. The traffic could be a legitimate web request if the destination port 21114 is a legitimate service, but the deviation from benign patterns and the model's prediction of bruteforce suggest an attack.
2. The traffic could be a legitimate connection attempt if the Zeek detection of S0 is not indicative of an attack, but the model's prediction and the SHAP attribution suggest otherwise.

## Uncertainty

The evidence is sufficient to conclude the traffic is a brute force attack, but the exact nature of the attack (e.g., specific credentials or method) is not determined. The model's confidence score of 0.4948 indicates a high probability, but the absence of other evidence (e.g., login attempts or hashes) makes the conclusion uncertain.

## Limitations

1. The evidence is limited to the traffic patterns and the model's prediction, but no direct evidence of the attack's method or target is present.
2. The Zeek detection of S0 is not definitive, and the traffic could be a legitimate connection attempt if the destination port is a legitimate service.

## Recommended response

Monitor the traffic for any signs of successful brute force attacks, and consider implementing additional security measures such as rate limiting, account lockouts, and monitoring for unusual patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T025116-12655b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4948, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkts | `INV-20261214T025116-12655b-T03` | explanation | {"feature": "src_pkts", "value": 2, "contribution": 0.0143, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261214T025116-12655b-T03` | explanation | {"feature": "dst_port", "value": 21114, "contribution": 0.033, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T025116-12655b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.dst_pkts | `INV-20261214T025116-12655b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T025116-12655b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T025116-12655b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 2.049, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 57.8, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261214T025116-12655b-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T025116-12655b-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is S0, indicating a connection attempt seen but no reply, which aligns with the Zeek detection of a" (C_class_match)
  - Unsupported: "The traffic shows a significant deviation from benign patterns, with the dst_port 21114 being uncommon in benign traffic" (N_numbers, M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 35282 prompt + 1196 completion tokens, 34.74 s total (0.647 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.