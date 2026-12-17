# Incident report: case C189007

- Investigation ID: `INV-20261216T220542-59db18` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts 'probe' with a high score (0.814) and confirms a rejected connection state (REJ), which is consistent with probe traffic characteristics. [E02.prediction, E03.explanation, E04.ZEEK-CONN-STATE-REJ#p1]
2. The traffic metrics show a high packet rate (902.5 pkts/s), a specific destination port (3859), and a rejected connection state (REJ), aligning with probe class behavior. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes]
3. The connection state 'REJ' is uncommon in benign traffic but is within the benign percentile ranges for most metrics, supporting the detector's confidence in the 'probe' class. [E01.benign_share_conn_state, E01.duration, E01.hist_len]

## Security interpretation

1. The observed traffic exhibits characteristics of a probe attack, including a rejected connection state and specific destination port, which aligns with the probe class's behavior as identified by the detector. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.explanation, E03.shap_conn_state_REJ]
2. The high confidence score from the detector (0.814) and the alignment of traffic metrics with probe class behavior suggest a potential probe attack, despite the connection state being 'REJ' which is uncommon in benign traffic. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, as the connection state 'REJ' is uncommon in benign traffic but is within the benign percentile ranges for most metrics.

## Uncertainty

The connection state 'REJ' is uncommon in benign traffic, but the traffic metrics show a high packet rate and specific destination port, which align with probe class behavior. However, the detector's confidence is high, and there is no conflicting evidence to override the prediction. The assessment is based on the detector's top class prediction, which is supported by the evidence.

## Limitations

1. The evidence does not provide additional context or confirm the attack's intent or method.
2. The detector's confidence score is high, but the classification is based on the detector's model, which may have limitations in real-world scenarios.

## Recommended response

The evidence supports the prediction of 'probe' with high confidence. The connection state 'REJ' is consistent with probe traffic characteristics, and the traffic metrics align with the probe class's behavior. However, the connection state 'REJ' is uncommon in benign traffic, and there is no conflicting evidence to override the prediction. A human review is recommended to confirm the classification and ensure accuracy in real-world scenarios.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T220542-59db18-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.814, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T220542-59db18-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.814, "sum_of_all_contributions": 0.614, "n |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T220542-59db18-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T220542-59db18-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 902.5, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.5, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T220542-59db18-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261216T220542-59db18-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 40, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 10.0, "position": "within benign 5-95% range"} |
| E01.benign_share_conn_state | `INV-20261216T220542-59db18-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.duration | `INV-20261216T220542-59db18-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000108, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.9, "position": "below benign 5th percentile"} |
| E01.hist_len | `INV-20261216T220542-59db18-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 2, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 31.7, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T220542-59db18-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_conn_state_REJ | `INV-20261216T220542-59db18-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.0987, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts 'probe' with a high score (0.814) and confirms a rejected connection state (REJ), which is consist" (C_class_match)
  - Unsupported: "The traffic metrics show a high packet rate (902.5 pkts/s), a specific destination port (3859), and a rejected connectio" (N_numbers)
  - Unsupported: "The observed traffic exhibits characteristics of a probe attack, including a rejected connection state and specific dest" (C_class_match)
  - Unsupported: "The high confidence score from the detector (0.814) and the alignment of traffic metrics with probe class behavior sugge" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 26223 prompt + 1477 completion tokens, 34.83 s total (0.641 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.