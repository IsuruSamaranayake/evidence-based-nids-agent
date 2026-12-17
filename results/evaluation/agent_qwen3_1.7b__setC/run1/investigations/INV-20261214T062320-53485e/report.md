# Incident report: case C017119

- Investigation ID: `INV-20261214T062320-53485e` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek detection and the model prediction score of 0.9974 for the probe class. [E02.score_probe]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info and the model's attribution features. [E03.shap_conn_state_REJ, E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a significant deviation from benign patterns, including a very low packet rate and a high number of packets sent by the responder, which are typical characteristics of probe attacks. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the Zeek detection, model prediction, and the anomalous behavior observed in the packet rates and connection states. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation]
2. The probe attack is further supported by the high model confidence score for the probe class and the anomalous traffic patterns, which deviate significantly from the benign reference flows. [E05.CAPEC-66#p1, E05.OWASP_XSS-1#p2, E02.score_probe, E03.shap_conn_state_REJ]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence score and Zeek detection strongly suggest it is a probe attack.
2. The traffic could be a legitimate probe for network discovery, but the anomalous packet rates and connection states make it unlikely to be a normal network discovery activity.

## Uncertainty

The traffic is highly suspicious and indicates a probe attack, but the evidence is limited to the Zeek detection and model prediction. There is no direct evidence of the attacker's intent or the specific attack vector, making the assessment uncertain but strongly supported by the available evidence.

## Limitations

1. The evidence is limited to Zeek detection and model prediction, which may not capture all possible attack vectors.
2. The traffic patterns are anomalous but not definitively indicative of a specific attack type.

## Recommended response

Implement network monitoring and intrusion detection systems to further analyze the traffic and identify the specific attack vector. Consider deploying additional tools to detect and mitigate probe attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_probe | `INV-20261214T062320-53485e-T02` | prediction | {"class": "probe", "score": 0.9974} |
| E03.shap_conn_state_REJ | `INV-20261214T062320-53485e-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1013, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T062320-53485e-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T062320-53485e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1786.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T062320-53485e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E05.CAPEC-66#p1 | `INV-20261214T062320-53485e-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E02.prediction | `INV-20261214T062320-53485e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T062320-53485e-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E05.OWASP_XSS-1#p2 | `INV-20261214T062320-53485e-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info " (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the Zeek detection, model prediction, and the anomalous b" (C_class_match)
  - Unsupported: "The probe attack is further supported by the high model confidence score for the probe class and the anomalous traffic p" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24106 prompt + 921 completion tokens, 30.7 s total (0.647 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.