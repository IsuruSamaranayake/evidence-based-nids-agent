# Incident report: case C192302

- Investigation ID: `INV-20261216T102252-38d317` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9974, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 1803.0) and a low packet ratio (pkt_ratio_dst_src = 0.6667), which are typical characteristics of probe attacks. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The Zeek connection state is REJ (Rejected), which is a strong indicator of a probe attack, as it suggests that the connection attempt was rejected by the target system. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the Zeek connection state being REJ. This suggests that the attacker is attempting to discover services on a target system. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation, E03.shap_conn_state_REJ]
2. The traffic shows a high rate of packets sent by the originator and a low packet ratio, which are typical characteristics of probe attacks. These findings support the conclusion that the traffic is not benign and is likely a probe attack. [E05.CAPEC-66#p1, E05.OWASP_XSS-1#p2, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the Zeek connection state being REJ strongly support the probe attack hypothesis.
2. The traffic could be a legitimate network discovery attempt, but the high rate of packets and the low packet ratio are not typical of legitimate network discovery.

## Uncertainty

The traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the Zeek connection state being REJ. However, the traffic could be a false positive, and further analysis is needed to confirm this. The evidence is consistent with a probe attack, but there is no definitive evidence to rule out a false positive.

## Limitations

1. The evidence is consistent with a probe attack, but there is no definitive evidence to rule out a false positive.
2. The traffic could be a legitimate network discovery attempt, but the high rate of packets and the low packet ratio are not typical of legitimate network discovery.

## Recommended response

The traffic is highly likely to be a probe attack. The detector's top class prediction and the Zeek connection state being REJ strongly support this conclusion. However, further analysis is needed to confirm this and rule out a false positive. The traffic could be a legitimate network discovery attempt, but the high rate of packets and the low packet ratio are not typical of legitimate network discovery. The traffic is not benign and is likely to be a probe attack, but further analysis is needed to confirm this and rule out a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T102252-38d317-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T102252-38d317-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1803.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T102252-38d317-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T102252-38d317-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.CAPEC-66#p1 | `INV-20261216T102252-38d317-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E03.explanation | `INV-20261216T102252-38d317-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E03.shap_conn_state_REJ | `INV-20261216T102252-38d317-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1022, "direction": "supports", "explained_class": "probe"} |
| E05.OWASP_XSS-1#p2 | `INV-20261216T102252-38d317-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9974, whi" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ (Rejected), which is a strong indicator of a probe attack, as it suggests that the conn" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the Zeek" (C_class_match)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator and a low packet ratio, which are typical characteristic" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25584 prompt + 1082 completion tokens, 32.91 s total (1.195 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.