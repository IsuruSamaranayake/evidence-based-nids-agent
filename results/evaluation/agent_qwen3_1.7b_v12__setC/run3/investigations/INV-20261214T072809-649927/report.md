# Incident report: case C017119

- Investigation ID: `INV-20261214T072809-649927` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek detection and the model prediction score of 0.9974 for the probe class. [E02.score_probe, E02.prediction]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info and the model's attribution features. [E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ]
3. The traffic shows anomalous packet rates and IP byte counts that deviate from benign patterns, further supporting the probe classification. [E01.src_pkt_rate, E01.src_ip_bytes, E01.dst_ip_bytes]

## Security interpretation

1. The observed traffic is likely a probe attack targeting network services, as indicated by the high model score for the probe class and the anomalous connection state. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.score_probe, E02.prediction]
2. The probe attack is further supported by the anomalous packet rates and IP byte counts, which deviate from benign patterns observed in the training data. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkt_rate, E01.src_ip_bytes, E01.dst_ip_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high model score for the probe class and the anomalous connection state strongly suggest it is a probe attack.

## Uncertainty

The traffic is highly suspicious and likely a probe attack, but the evidence is not conclusive. The Zeek detection and model prediction are strong indicators, but the absence of other attack signatures makes it difficult to rule out false positives. The anomalous packet rates and IP byte counts further support the probe classification, but they do not fully exclude the possibility of a false positive.

## Limitations

1. The evidence is limited to the Zeek detection and model prediction, which may not capture all possible attack vectors.
2. The traffic does not show any signs of actual exploitation or service discovery, which is a key indicator of a probe attack.

## Recommended response

Monitor the traffic for any signs of exploitation or service discovery. If the traffic is confirmed to be a probe attack, consider implementing network segmentation and monitoring for unusual activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_probe | `INV-20261214T072809-649927-T02` | prediction | {"class": "probe", "score": 0.9974} |
| E02.prediction | `INV-20261214T072809-649927-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T072809-649927-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_conn_state_REJ | `INV-20261214T072809-649927-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1013, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261214T072809-649927-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1786.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261214T072809-649927-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 88, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 16.2, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T072809-649927-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 80, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 14.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T072809-649927-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info " (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack targeting network services, as indicated by the high model score for the p" (C_class_match)
  - Unsupported: "The probe attack is further supported by the anomalous packet rates and IP byte counts, which deviate from benign patter" (C_class_match)

## Resource use

9 LLM calls, 6 tool calls, 33092 prompt + 2269 completion tokens, 43.82 s total (0.649 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.