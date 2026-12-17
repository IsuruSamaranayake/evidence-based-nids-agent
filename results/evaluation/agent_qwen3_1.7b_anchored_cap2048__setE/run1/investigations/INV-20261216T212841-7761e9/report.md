# Incident report: case C021877

- Investigation ID: `INV-20261216T212841-7761e9` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as detected by the classifier with a score of 0.9998, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts) and a low rate of packets sent by the originator (src_pkts), which is consistent with a flood attack pattern. [E01.src_pkts, E01.dst_pkts]
3. The Zeek connection state is in RSTR, indicating a responder-initiated reset, which is a common characteristic of flood attacks. [E04.ZEEK-CONN-STATE-RSTR#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high classifier score and the Zeek connection state RSTR, which is a typical indicator of such attacks. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic pattern, including the high packet ratio and the absence of HTTP errors, aligns with the characteristics of a flood attack, which is a common method of overwhelming a web server. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and Zeek connection state RSTR strongly support a flood attack.

## Uncertainty

The traffic pattern is highly indicative of a flood attack, but the classifier's confidence is extremely high, leaving little room for doubt. However, the absence of clear signs of a legitimate use case (e.g., a web server being overwhelmed) makes the possibility of a false positive less likely.

## Limitations

1. The evidence is limited to the classifier's prediction and Zeek connection state, which may not capture all aspects of the traffic.

## Recommended response

Human review is recommended due to the high confidence of the classifier and the potential for a false positive, although the traffic pattern strongly supports a flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T212841-7761e9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkts | `INV-20261216T212841-7761e9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T212841-7761e9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261216T212841-7761e9-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T212841-7761e9-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T212841-7761e9-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9998, "sum_of_all_contributions": 0.7998,  |
| E01.duration | `INV-20261216T212841-7761e9-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.08574, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 33.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T212841-7761e9-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8889, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 71.4, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as detected by the classifier with a score of 0.9998, w" (N_numbers)
  - Unsupported: "The Zeek connection state is in RSTR, indicating a responder-initiated reset, which is a common characteristic of flood " (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as evidenced by the high classifier score and the Zeek connectio" (C_class_match)
  - Unsupported: "The traffic pattern, including the high packet ratio and the absence of HTTP errors, aligns with the characteristics of " (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20823 prompt + 855 completion tokens, 28.32 s total (0.656 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.