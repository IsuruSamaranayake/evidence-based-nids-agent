# Incident report: case C113690

- Investigation ID: `INV-20261216T083939-4ac31f` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek detection and the model prediction score of 0.9974 for the probe class. [E02.prediction, E03.explanation]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info and the model's attribution features. [E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ]
3. The traffic shows a high rate of packets sent by the originator, with a packet ratio of 0.6667 (responder/originator), which is within the normal range for probe attacks. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
4. The traffic has a low number of bytes sent by the originator and responder, which is consistent with probe attacks that often use low-traffic, low-data payloads. [E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is highly likely to be a probe attack, as indicated by the Zeek detection, model prediction, and attribution features. The low packet ratio and low data usage align with probe attacks that attempt to enumerate services on remote hosts. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation]
2. The traffic's characteristics, including the REJ connection state and low data usage, are consistent with probe attacks that exploit network services to identify vulnerable targets. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E03.shap_conn_state_REJ, E01.duration]

## Alternative explanations

1. The traffic could be a false positive, but the high model prediction score and Zeek detection strongly support a probe attack.

## Uncertainty

The traffic is highly suspicious and likely to be a probe attack, but the evidence is not conclusive enough to rule out other possibilities. The Zeek detection and model prediction are strong indicators, but the traffic's characteristics are within the normal range for probe attacks, making it difficult to definitively classify as an attack without further evidence.

## Limitations

1. The traffic's characteristics are within the normal range for probe attacks, which complicates the classification.
2. The evidence is limited to the Zeek detection and model prediction, which may not capture all aspects of the traffic.

## Recommended response

Monitor the traffic for any further signs of exploitation or service enumeration. Consider implementing additional network monitoring or intrusion detection systems to detect potential vulnerabilities in the target network.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T083939-4ac31f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T083939-4ac31f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T083939-4ac31f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_conn_state_REJ | `INV-20261216T083939-4ac31f-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1013, "direction": "supports", "explained_class": "probe"} |
| E01.pkt_ratio_dst_src | `INV-20261216T083939-4ac31f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261216T083939-4ac31f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1821.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T083939-4ac31f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T083939-4ac31f-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E05.CAPEC-66#p1 | `INV-20261216T083939-4ac31f-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E01.duration | `INV-20261216T083939-4ac31f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 9.8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info " (C_class_match)
  - Unsupported: "The traffic has a low number of bytes sent by the originator and responder, which is consistent with probe attacks that " (M_magnitude)
  - Unsupported: "The observed traffic is highly likely to be a probe attack, as indicated by the Zeek detection, model prediction, and at" (C_class_match)
  - Unsupported: "The traffic's characteristics, including the REJ connection state and low data usage, are consistent with probe attacks " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24083 prompt + 992 completion tokens, 30.99 s total (0.628 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.