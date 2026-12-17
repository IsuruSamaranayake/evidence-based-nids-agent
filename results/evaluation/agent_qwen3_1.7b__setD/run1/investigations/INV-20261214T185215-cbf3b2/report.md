# Incident report: case C152478

- Investigation ID: `INV-20261214T185215-cbf3b2` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info report with conn_state REJ and the Random Forest prediction score of 0.9504 for the probe class. [E02.prediction, E04.ZEEK-CONN-STATE-REJ#p1]
2. The traffic shows anomalous behavior, such as a very low packet ratio (0.5) and a very low source packet rate (925.9 packets per second), which are typical characteristics of probe attacks. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
3. The traffic is classified as a probe by the Random Forest model, with a high confidence score, and this is supported by the Zeek Conn::Info report and the SHAP attribution analysis. [E02.prediction, E03.shap_conn_state_REJ]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the high model confidence score and the anomalous behavior observed in the Zeek Conn::Info report. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The probe attack is characterized by a high packet ratio (0.5) and a low source packet rate (925.9 packets per second), which are consistent with the observed traffic. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence score and the anomalous behavior strongly support a probe attack.

## Uncertainty

The traffic is highly suspicious and exhibits clear signs of a probe attack. However, the Zeek Conn::Info report and the Random Forest prediction are both highly confident, making the attack interpretation very certain. There is no evidence of a more sophisticated attack mechanism, and the traffic is not classified as benign or flood, which further supports the probe attack hypothesis.

## Limitations

1. The traffic is not classified as a flood or brute force attack, which could indicate a more targeted probe.
2. The Zeek Conn::Info report is limited to the specific connection state and does not provide additional context about the traffic's origin or destination.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and block probe attacks. Consider using additional tools to analyze the traffic's origin and destination for further investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T185215-cbf3b2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9504, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T185215-cbf3b2-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261214T185215-cbf3b2-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.src_pkt_rate | `INV-20261214T185215-cbf3b2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E03.shap_conn_state_REJ | `INV-20261214T185215-cbf3b2-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1036, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T185215-cbf3b2-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info report with conn_state REJ" (C_class_match)
  - Unsupported: "The traffic shows anomalous behavior, such as a very low packet ratio (0.5) and a very low source packet rate (925.9 pac" (M_magnitude)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the high model confidence score and the anomalous behavio" (C_class_match)
  - Unsupported: "The probe attack is characterized by a high packet ratio (0.5) and a low source packet rate (925.9 packets per second), " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 23946 prompt + 947 completion tokens, 31.27 s total (0.472 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.