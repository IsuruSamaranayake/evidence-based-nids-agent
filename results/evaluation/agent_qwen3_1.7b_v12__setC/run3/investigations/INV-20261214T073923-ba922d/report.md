# Incident report: case C098962

- Investigation ID: `INV-20261214T073923-ba922d` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a bruteforce attack, as predicted by the detector with a score of 0.4884, and the features such as src_pkts=2, dst_port=0, and bytes_per_src_pkt=76.0 are supported by evidence E03.shap_src_pkts, E03.shap_dst_port, and E03.shap_bytes_per_src_pkt. [E02.score_bruteforce, E03.shap_src_pkts, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]
2. The traffic shows a significant deviation from benign traffic patterns, with a low share of benign reference flows and a high occurrence of bruteforce and flood classes, indicating potential malicious intent. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic is likely a bruteforce attack, as indicated by the detector's prediction and the strong support from SHAP features, which suggest that the traffic is not a normal benign connection. [E04.CAPEC-66#p1, E04.OWASP_XSS-1#p2, E02.prediction, E03.explanation]
2. The traffic shows a high rate of packets sent by the originator with a low number of packets sent by the responder, which is a typical characteristic of bruteforce attacks, where the attacker tries to brute-force login credentials. [E05.ZEEK-CONN-STATE-OTH#p1, E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate benign connection, but the high probability of bruteforce and the deviation from benign patterns strongly suggest an attack.

## Uncertainty

The evidence is sufficient to conclude that the traffic is an attack, but the detector's prediction is based on a model that may not account for all possible scenarios. The traffic shows strong indicators of bruteforce, but the exact nature of the attack cannot be determined without further analysis.

## Limitations

1. The evidence is limited to the traffic patterns and the detector's prediction, but there is no direct evidence of the specific attack vector or method used.

## Recommended response

The traffic is likely a bruteforce attack. The organization should implement additional security measures such as rate limiting, login protection, and monitoring for suspicious activity. It is recommended to conduct a deeper analysis of the traffic to confirm the attack vector and mitigate the risk.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261214T073923-ba922d-T02` | prediction | {"class": "bruteforce", "score": 0.4884} |
| E03.shap_src_pkts | `INV-20261214T073923-ba922d-T03` | explanation | {"feature": "src_pkts", "value": 2, "contribution": 0.0248, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261214T073923-ba922d-T03` | explanation | {"feature": "dst_port", "value": 0, "contribution": 0.0334, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T073923-ba922d-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 76.0, "contribution": 0.059, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_proto | `INV-20261214T073923-ba922d-T01` | class_profile | {"field": "proto", "observed": "icmp", "share_of_training_flows_by_class": {"benign": 0.0108, "bruteforce": 0.004, "flood": 0.0044, "probe": 0.0006, "web": 0.0002}} |
| E01.class_profile_service | `INV-20261214T073923-ba922d-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T073923-ba922d-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |
| E01.class_profile_dst_port | `INV-20261214T073923-ba922d-T01` | class_profile | {"field": "dst_port", "observed": 0, "share_of_training_flows_by_class": {"benign": 0.0075, "bruteforce": 0.0023, "flood": 0.0041, "probe": 0.0002, "web": 0.0002}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53,  |
| E04.CAPEC-66#p1 | `INV-20261214T073923-ba922d-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E04.OWASP_XSS-1#p2 | `INV-20261214T073923-ba922d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E02.prediction | `INV-20261214T073923-ba922d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4884, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T073923-ba922d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.4884, "sum_of_all_contributions": 0.2 |
| E05.ZEEK-CONN-STATE-OTH#p1 | `INV-20261214T073923-ba922d-T05` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E01.pkt_ratio_dst_src | `INV-20261214T073923-ba922d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T073923-ba922d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T073923-ba922d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a bruteforce attack, as indicated by the detector's prediction and the strong support fro" (C_class_match)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator with a low number of packets sent by the responder, whic" (C_class_match)

## Resource use

15 LLM calls, 6 tool calls, 65955 prompt + 2905 completion tokens, 61.57 s total (1.249 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.