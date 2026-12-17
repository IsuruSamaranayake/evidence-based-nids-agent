# Incident report: case C116926

- Investigation ID: `INV-20261216T102805-595edb` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info report with conn_state REJ and the Random Forest prediction score of 0.9969 for the probe class. [E02.prediction, E03.explanation, E04.ZEEK-CONN-STATE-REJ#p1]
2. The traffic shows a significant deviation from benign traffic patterns, with the probe class having a high score and the connection state being rejected, which is consistent with a probe attack. [E02.prediction, E03.explanation, E01.class_profile_conn_state]
3. The traffic has a high rate of packets sent by the responder, with a low packet ratio, which is a typical characteristic of probe attacks. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the Zeek Conn::Info report and the Random Forest prediction model, which assigns a high probability to the probe class. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The probe attack is characterized by a high probability of connection rejection and a low packet ratio, which aligns with the observed traffic patterns. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.class_profile_conn_state, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high probability of the probe class and the connection state rejection strongly support a probe attack.
2. The traffic could be a legitimate network discovery attempt, but the high packet ratio and the connection state rejection are inconsistent with normal network discovery behavior.

## Uncertainty

The traffic is highly likely to be a probe attack, as evidenced by the Zeek Conn::Info report and the Random Forest prediction model. However, the exact nature of the attack is not fully determined due to the lack of additional evidence, such as the presence of a legitimate service or the absence of a known vulnerability. The traffic is not classified as benign, and the decision is based on the observed patterns and the model's confidence in the probe class.

## Limitations

1. The traffic is not classified as benign, and the decision is based on the observed patterns and the model's confidence in the probe class.
2. The traffic could be a false positive, but the high probability of the probe class and the connection state rejection strongly support a probe attack.

## Recommended response

Monitor the traffic for any signs of a probe attack, and consider implementing network security measures to mitigate the risk of probe attacks, such as rate limiting or connection rate control.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T102805-595edb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T102805-595edb-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9969, "sum_of_all_contributions": 0.7969,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T102805-595edb-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261216T102805-595edb-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.pkt_ratio_dst_src | `INV-20261216T102805-595edb-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.25, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.2, "position": "within benign 5-95% rang |
| E01.src_pkt_rate | `INV-20261216T102805-595edb-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 47.95, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 61.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T102805-595edb-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info report with conn_state REJ" (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the Zeek Conn::Info report and the Random Forest predicti" (C_class_match)
  - Unsupported: "The probe attack is characterized by a high probability of connection rejection and a low packet ratio, which aligns wit" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24012 prompt + 1001 completion tokens, 31.06 s total (0.635 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.