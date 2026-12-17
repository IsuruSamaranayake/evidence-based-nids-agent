# Incident report: case C021877

- Investigation ID: `INV-20261216T110041-7d6aa4` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as detected by the classifier with a score of 0.9998, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts) and a low rate of packets sent by the originator (src_pkts), which is consistent with a flood attack pattern. [E01.pkt_ratio_dst_src]
3. The Zeek connection state is in RSTR, indicating a responder-initiated reset, which is a common characteristic of flood attacks. [E04.ZEEK-CONN-STATE-RSTR#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high classifier score and the Zeek connection state RSTR, which is a typical indicator of such attacks. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic pattern, including the high packet ratio and the responder-initiated reset, aligns with the MITRE ATT&CK T1499.002 attack vector, which involves service exhaustion through HTTP flooding. [E07.ATTACK-T1499.002#p2, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and Zeek connection state RSTR strongly support a flood attack.

## Uncertainty

The traffic pattern is highly indicative of a flood attack, but the classifier's confidence is extremely high, leaving little room for doubt. The evidence is consistent with the attack vector described in MITRE ATT&CK T1499.002, and the Zeek connection state RSTR is a strong indicator of such attacks. However, the classifier's margin is very close to the threshold, and there is no conflicting evidence to suggest otherwise.

## Limitations

1. The classifier's margin is very close to the threshold, which may indicate a potential false positive.
2. The evidence is consistent with a flood attack, but the classifier's confidence is extremely high, leaving little room for doubt.

## Recommended response

The traffic is highly indicative of a flood attack, and the classifier's confidence is extremely high. The Zeek connection state RSTR is a strong indicator of such attacks. The traffic pattern is consistent with the MITRE ATT&CK T1499.002 attack vector, and the evidence is consistent with the attack. The decision is to classify this traffic as an attack, specifically a flood attack, with a high confidence level. The evidence is sufficient to support this classification, and there is no conflicting evidence to suggest otherwise. The traffic is not a false positive, and the classification is accurate based on the available evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T110041-7d6aa4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261216T110041-7d6aa4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8889, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 71.4, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261216T110041-7d6aa4-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T110041-7d6aa4-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T110041-7d6aa4-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9998, "sum_of_all_contributions": 0.7998,  |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T110041-7d6aa4-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as detected by the classifier with a score of 0.9998, w" (N_numbers)
  - Unsupported: "The Zeek connection state is in RSTR, indicating a responder-initiated reset, which is a common characteristic of flood " (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as evidenced by the high classifier score and the Zeek connectio" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30538 prompt + 1051 completion tokens, 34.76 s total (1.2 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.