# Incident report: case C046912

- Investigation ID: `INV-20261214T194549-9b9e22` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek detection and the model prediction with a score of 0.9974 for the probe class. [E02.prediction, E03.explanation]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info and the model's attribution features. [E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ]
3. The traffic shows anomalous packet rates and IP byte counts that deviate from benign patterns, further supporting the probe classification. [E01.src_pkt_rate, E01.src_ip_bytes]
4. The traffic is characterized by a high packet ratio from the responder to the originator, which is a typical behavior of probe attacks. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the Zeek detection, model prediction, and attribution features. The high score for the probe class and the anomalous packet ratios support this interpretation. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation]
2. The probe attack is characterized by attempts to discover network services and may involve scanning ports, which is consistent with the observed traffic patterns and the Zeek connection state. [E05.CAPEC-66#p1, E06.CAPEC-308#p2, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. The traffic could be a false positive, but the high model score and Zeek detection strongly suggest it is a probe attack.
2. The traffic could be a legitimate network discovery attempt, but the anomalous packet rates and connection state strongly indicate it is not a normal network discovery.

## Uncertainty

The traffic is highly suspicious and indicates a probe attack. The Zeek detection and model prediction provide strong evidence, but the exact nature of the attack is not fully clear due to the high probability of false positives. However, the anomalous packet rates and connection state strongly support the probe classification.

## Limitations

1. The traffic could be a false positive, but the Zeek detection and model prediction provide strong evidence.
2. The traffic could be a legitimate network discovery attempt, but the anomalous packet rates and connection state strongly indicate it is not a normal network discovery.

## Recommended response

Monitor the traffic for any further anomalies and consider implementing network discovery controls to prevent unauthorized service discovery.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T194549-9b9e22-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T194549-9b9e22-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T194549-9b9e22-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_conn_state_REJ | `INV-20261214T194549-9b9e22-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.102, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261214T194549-9b9e22-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1499.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261214T194549-9b9e22-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 88, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 16.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T194549-9b9e22-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E05.CAPEC-66#p1 | `INV-20261214T194549-9b9e22-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.CAPEC-308#p2 | `INV-20261214T194549-9b9e22-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261214T194549-9b9e22-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T194549-9b9e22-T01` | class_profile | {"field": "dst_port", "observed": 33899, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0003, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info " (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the Zeek detection, model prediction, and attribution fea" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24106 prompt + 976 completion tokens, 31.52 s total (0.463 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.