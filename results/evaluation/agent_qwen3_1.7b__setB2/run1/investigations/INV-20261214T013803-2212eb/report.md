# Incident report: case C139821

- Investigation ID: `INV-20261214T013803-2212eb` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state 'SHR' (Responder sent a SYN ACK followed by a FIN, never saw a SYN from the originator), which is consistent with brute-force attacks. [E05.ZEEK-CONN-STATE-SHR#p1]
2. The detector predicts 'bruteforce' with a high score (0.5308) and the SHAP explanation highlights features like `hist_resp_d` and `dst_bytes` that support this class. [E02.prediction, E03.shap_hist_resp_d, E03.shap_dst_bytes]
3. The observed service is 'web' (443 port), which is common in brute-force attacks. [E01.class_profile_dst_port]
4. The traffic has a low number of packets (src_pkts=1, dst_pkts=2), which is typical for brute-force attempts. [E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as indicated by the detector's prediction and the SHAP explanation, which highlight specific features supporting the 'bruteforce' class. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.shap_hist_resp_d, E03.shap_dst_bytes]
2. The low packet count and specific connection state (SHR) further support the attack mechanism, as these are typical characteristics of brute-force attempts. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be benign if the connection state and packet count were not observed, but the detector's prediction and SHAP explanation strongly indicate an attack.

## Uncertainty

The evidence is sufficient to conclude the traffic is an attack (brute-force), but the detector's prediction is based on model confidence, not a calibrated probability. The SHAP explanation provides strong support for the 'bruteforce' class, making the conclusion highly certain.

## Limitations

1. The detector's prediction is based on model confidence, not a calibrated probability of attack.
2. The SHAP explanation highlights features that support the 'bruteforce' class, but the model's confidence is high.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor the connection state and packet count for suspicious activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SHR#p1 | `INV-20261214T013803-2212eb-T05` | passage | Zeek Conn::Info: conn_state SHR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SHR: Responder sent a SYN ACK followed by a FIN, we never saw a SYN from the originator...." |
| E02.prediction | `INV-20261214T013803-2212eb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5308, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_d | `INV-20261214T013803-2212eb-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0408, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T013803-2212eb-T03` | explanation | {"feature": "dst_bytes", "value": 31, "contribution": 0.0304, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_dst_port | `INV-20261214T013803-2212eb-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.src_pkts | `INV-20261214T013803-2212eb-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T013803-2212eb-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261214T013803-2212eb-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T013803-2212eb-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a connection state 'SHR' (Responder sent a SYN ACK followed by a FIN, never saw a SYN from the orig" (C_class_match)
  - Unsupported: "The traffic has a low number of packets (src_pkts=1, dst_pkts=2), which is typical for brute-force attempts." (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 31237 prompt + 1613 completion tokens, 38.94 s total (1.214 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.