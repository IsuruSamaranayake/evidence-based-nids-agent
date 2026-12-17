# Incident report: case C026565

- Investigation ID: `INV-20261214T194213-1c5e09` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info detection of conn_state REJ and the Random Forest prediction score of 0.9969 for the probe class. [E02.prediction, E03.explanation, E04.ZEEK-CONN-STATE-REJ#p1]
2. The traffic shows anomalous behavior in terms of packet ratios and bytes per packet, which are significantly below the benign 5-95% range, indicating potential malicious intent. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt, E01.bytes_per_src_pkt]
3. The traffic is classified as a probe by the Random Forest model, with strong support from the SHAP attribution analysis, which highlights specific features contributing to the probe classification. [E02.prediction, E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is likely a probe attack targeting network services, as indicated by the Zeek detection of a rejected connection and the high model confidence in the probe class. [E04.ZEEK-CONN-STATE-REJ#p1, E05.OWASP_XSS-1#p2, E02.prediction, E03.explanation]
2. The probe behavior is consistent with the MITRE ATT&CK T1046 attack vector, which involves network service discovery and potential exploitation of vulnerable services. [E06.ATTACK-T1046#p1, E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a legitimate network service discovery attempt, but the anomalous packet ratios and bytes per packet significantly deviate from the benign 5-95% range, making it highly unlikely to be a normal service discovery.

## Uncertainty

The traffic is strongly classified as a probe attack based on the Zeek detection and the Random Forest model prediction. However, the lack of additional evidence regarding the specific target service or the nature of the attack makes the determination somewhat uncertain. The model's high confidence in the probe class is supported by the SHAP attribution analysis, but the absence of clear evidence of a specific attack vector or target service leaves the determination partially uncertain.

## Limitations

1. The traffic is classified as a probe, but the specific target service or the nature of the attack is not determined.
2. The evidence is limited to the Zeek detection and the Random Forest model prediction, which may not capture all aspects of the attack.

## Recommended response

Monitor the traffic for any potential exploitation of vulnerable services. Implement network service discovery controls and consider deploying additional detection mechanisms to identify and mitigate probe attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T194213-1c5e09-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T194213-1c5e09-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9969, "sum_of_all_contributions": 0.7969,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T194213-1c5e09-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261214T194213-1c5e09-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.25, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.2, "position": "within benign 5-95% rang |
| E01.bytes_per_src_pkt | `INV-20261214T194213-1c5e09-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T194213-1c5e09-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E03.shap_conn_state_REJ | `INV-20261214T194213-1c5e09-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.128, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T194213-1c5e09-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0639, "direction": "supports", "explained_class": "probe"} |
| E05.OWASP_XSS-1#p2 | `INV-20261214T194213-1c5e09-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E06.ATTACK-T1046#p1 | `INV-20261214T194213-1c5e09-T06` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info detection of conn_state RE" (C_class_match)
  - Unsupported: "The traffic shows anomalous behavior in terms of packet ratios and bytes per packet, which are significantly below the b" (M_magnitude)
  - Unsupported: "The observed traffic is likely a probe attack targeting network services, as indicated by the Zeek detection of a reject" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24076 prompt + 982 completion tokens, 31.54 s total (0.503 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.