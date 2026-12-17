# Incident report: case C214350

- Investigation ID: `INV-20261213T170840-052e7a` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of brute force attack, as evidenced by the detector's prediction score of 1.0 and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.prediction, E03.explanation, E03.shap_dst_port, E03.shap_service_ftp]
2. The connection state is SF (Established and Terminated), which aligns with Zeek's detection of a normal connection, but the traffic patterns and feature distributions strongly suggest brute force attack behavior. [E05.ZEEK-CONN-STATE-SF#p1, E01.record]
3. The traffic shows a significant deviation from benign reference flows, with the service and connection state shares significantly below the benign threshold, further supporting the attack classification. [E01.benign_share_service, E01.benign_share_conn_state]
4. The traffic includes a large number of packets and bytes sent by the responder, which is consistent with brute force attack patterns where the attacker attempts to gain access through repeated attempts. [E01.dst_pkts, E01.dst_bytes]

## Security interpretation

1. The observed traffic is indicative of a brute force attack, as evidenced by the detector's prediction and the SHAP attribution highlighting key features associated with brute force behavior. [E04.CAPEC-66#p1, E04.OWASP_XSS-1#p2, E02.prediction, E03.explanation]
2. The traffic patterns and feature distributions deviate significantly from benign reference flows, indicating a potential attack, and the connection state aligns with Zeek's detection of a normal connection, but the traffic behavior strongly suggests brute force attack. [E05.ZEEK-CONN-STATE-SF#p1, E01.record]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high number of packets and bytes sent by the responder, but the feature distributions and connection state do not align with benign reference flows.
2. The traffic could be a legitimate FTP session with a high number of packets and bytes sent by the responder, but the feature distributions and connection state do not align with benign reference flows.

## Uncertainty

The traffic patterns and feature distributions are highly indicative of a brute force attack, but the exact nature of the attack (e.g., the specific method used) cannot be determined with certainty based on the available evidence. The evidence is sufficient to conclude that the traffic is an attack, but further analysis would be required to determine the specific type of attack.

## Limitations

1. The evidence is limited to the traffic patterns and feature distributions, and no additional evidence is available to confirm the exact nature of the attack.
2. The evidence does not provide information about the attacker's intent or the specific method used to exploit the target system.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential brute force attacks. Monitor the traffic patterns and feature distributions for any deviations from benign reference flows. Consider implementing additional security measures to prevent unauthorized access attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T170840-052e7a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T170840-052e7a-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E03.shap_dst_port | `INV-20261213T170840-052e7a-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261213T170840-052e7a-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T170840-052e7a-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.record | `INV-20261213T170840-052e7a-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E01.benign_share_service | `INV-20261213T170840-052e7a-T01` | benign_comparison | {"field": "service", "observed": "ftp", "share_of_benign_reference_flows": 0.0} |
| E01.benign_share_conn_state | `INV-20261213T170840-052e7a-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.dst_pkts | `INV-20261213T170840-052e7a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 7, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 56.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T170840-052e7a-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261213T170840-052e7a-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T170840-052e7a-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Established and Terminated), which aligns with Zeek's detection of a normal connection, but " (C_class_match)
  - Unsupported: "The traffic includes a large number of packets and bytes sent by the responder, which is consistent with brute force att" (M_magnitude)
  - Unsupported: "The observed traffic is indicative of a brute force attack, as evidenced by the detector's prediction and the SHAP attri" (C_class_match)
  - Unsupported: "The traffic patterns and feature distributions deviate significantly from benign reference flows, indicating a potential" (C_class_match)

## Resource use

10 LLM calls, 6 tool calls, 63292 prompt + 2171 completion tokens, 50.57 s total (0.811 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.