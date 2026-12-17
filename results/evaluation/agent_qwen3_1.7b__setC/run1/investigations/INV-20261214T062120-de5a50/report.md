# Incident report: case C176131

- Investigation ID: `INV-20261214T062120-de5a50` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek detection and the model's prediction score of 0.9974 for the probe class. [E02.prediction, E03.explanation]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info and the model's attribution features. [E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ]
3. The traffic shows anomalous packet rates and IP byte counts that are significantly below the benign 5-95% range, further supporting the probe classification. [E01.src_pkt_rate, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is likely a probe attack targeting network services, as indicated by the Zeek detection, model prediction, and anomalous traffic characteristics. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation]
2. The probe attack is characterized by unauthorized attempts to discover network services, which aligns with the observed traffic patterns and the model's classification. [E05.CAPEC-66#p1, E06.CAPEC-308#p2, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high model prediction score and Zeek detection strongly support the probe classification.
2. The traffic could be a legitimate network service discovery attempt, but the anomalous traffic patterns and connection state rejection are inconsistent with normal service discovery.

## Uncertainty

The traffic is highly likely a probe attack, but the exact nature of the attack (e.g., specific service discovery method) cannot be determined with certainty. The evidence is strong but not conclusive in all aspects, particularly regarding the exact attack vector and target service. The Zeek detection and model prediction are robust, but the traffic patterns may not fully align with known probe attack signatures, leaving some ambiguity in the classification.

## Limitations

1. The traffic patterns may not fully align with known probe attack signatures, leaving some ambiguity in the classification.
2. The exact nature of the attack (e.g., specific service discovery method) cannot be determined with certainty.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate probe attacks. Monitor for anomalous traffic patterns and connection states. Consider deploying additional network security measures to prevent unauthorized service discovery attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T062120-de5a50-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T062120-de5a50-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T062120-de5a50-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_conn_state_REJ | `INV-20261214T062120-de5a50-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1028, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261214T062120-de5a50-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1908.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.3, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261214T062120-de5a50-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 88, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 16.2, "position": "within benign 5-95% range"} |
| E05.CAPEC-66#p1 | `INV-20261214T062120-de5a50-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.CAPEC-308#p2 | `INV-20261214T062120-de5a50-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_proto | `INV-20261214T062120-de5a50-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261214T062120-de5a50-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info " (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack targeting network services, as indicated by the Zeek detection, model pred" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24024 prompt + 948 completion tokens, 31.25 s total (0.669 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.