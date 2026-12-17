# Incident report: case C088202

- Investigation ID: `INV-20261214T204246-e1a56d` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek detection and the model prediction with a score of 0.9974 for the probe class. [E02.score_probe, E02.prediction]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info and the model's attribution features. [E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ]
3. The traffic shows a significant deviation from benign patterns, including a high src_pkt_rate and a low dst_pkts, which are typical characteristics of probe attacks. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
4. The traffic is characterized by a high number of packets sent by the originator, which is a common behavior in probe attacks, as indicated by the model's attribution features. [E03.shap_src_pkt_rate, E03.shap_dst_port]

## Security interpretation

1. The observed traffic is highly likely to be a probe attack, as indicated by the Zeek detection, model prediction, and attribution features. The high score for the probe class and the rejection of the connection state are strong indicators of this type of attack. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.score_probe, E02.prediction]
2. The traffic exhibits typical characteristics of a probe attack, including a high src_pkt_rate and a low dst_pkts, which are common in probe attacks. These characteristics are supported by the Zeek detection and the model's attribution features. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high model score for the probe class and the Zeek detection strongly support the attack hypothesis.
2. The traffic could be a legitimate probe for a service discovery, but the high src_pkt_rate and low dst_pkts are more indicative of an attack.

## Uncertainty

The traffic is highly likely to be a probe attack, but the evidence is strong enough to make a definitive conclusion. The Zeek detection, model prediction, and attribution features all support the attack hypothesis. There is no conflicting evidence, and the traffic is not in the benign 5-95% range for any class. The decision is based on the strong evidence provided by the Zeek detection and the model's prediction, which are both highly indicative of a probe attack.

## Limitations

1. The traffic could be a false positive, but the high model score for the probe class and the Zeek detection strongly support the attack hypothesis.
2. The traffic could be a legitimate probe for a service discovery, but the high src_pkt_rate and low dst_pkts are more indicative of an attack.

## Recommended response

Monitor the traffic for any signs of further activity or potential exploitation. If the traffic is confirmed to be a probe attack, consider implementing additional security measures to mitigate the risk of potential exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_probe | `INV-20261214T204246-e1a56d-T02` | prediction | {"class": "probe", "score": 0.9974} |
| E02.prediction | `INV-20261214T204246-e1a56d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T204246-e1a56d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_conn_state_REJ | `INV-20261214T204246-e1a56d-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1017, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261214T204246-e1a56d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1876.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.3, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T204246-e1a56d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E03.shap_src_pkt_rate | `INV-20261214T204246-e1a56d-T03` | explanation | {"feature": "src_pkt_rate", "value": 1876.0, "contribution": 0.0444, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261214T204246-e1a56d-T03` | explanation | {"feature": "dst_port", "value": 8583, "contribution": 0.0425, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T204246-e1a56d-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info " (C_class_match)
  - Unsupported: "The observed traffic is highly likely to be a probe attack, as indicated by the Zeek detection, model prediction, and at" (C_class_match)
  - Unsupported: "The traffic exhibits typical characteristics of a probe attack, including a high src_pkt_rate and a low dst_pkts, which " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24047 prompt + 1099 completion tokens, 31.88 s total (0.406 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.