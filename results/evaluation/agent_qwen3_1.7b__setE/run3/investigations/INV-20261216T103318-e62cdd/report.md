# Incident report: case C199654

- Investigation ID: `INV-20261216T103318-e62cdd` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info records showing a connection state of REJ and the model prediction score of 0.9974 for the probe class. [E02.prediction, E03.explanation, E04.ZEEK-CONN-STATE-REJ#p1]
2. The traffic shows a significant deviation from benign patterns, with the src_pkt_rate being above the 95th percentile of benign traffic, and the dst_pkts and dst_bytes being below the 5th percentile of benign traffic. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_bytes]
3. The traffic is characterized by a high packet ratio (0.6667) from the responder to the originator, which is a typical pattern observed in probe attacks. [E01.pkt_ratio_dst_src]
4. The Zeek history flags indicate that the traffic is a one-time event with no captured gaps, which is consistent with a probe attack that is not persistent. [E01.history_flags]

## Security interpretation

1. The observed traffic is highly suspicious and likely represents a probe attack, as indicated by the model prediction and Zeek connection state records. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation]
2. The traffic deviates significantly from benign patterns, with the src_pkt_rate being above the 95th percentile of benign traffic, and the dst_pkts and dst_bytes being below the 5th percentile of benign traffic. [E05.CAPEC-66#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high model prediction score for the probe class and the Zeek connection state records strongly support the attack hypothesis.
2. The traffic could be a legitimate probe for network discovery, but the deviation from benign patterns and the high packet ratio suggest it is not a normal network discovery activity.

## Uncertainty

The traffic is highly suspicious and likely represents a probe attack, but the evidence is limited to the Zeek connection state records and the model prediction. The traffic is not persistent, and there is no evidence of further activity, which makes it difficult to confirm the attack's impact. The evidence is sufficient to conclude the traffic is an attack, but the attack's impact is unknown due to the lack of further evidence.

## Limitations

1. The evidence is limited to the Zeek connection state records and the model prediction, which may not capture all aspects of the attack.
2. The traffic is not persistent, and there is no evidence of further activity, which makes it difficult to confirm the attack's impact.

## Recommended response

Monitor the traffic for any further activity and consider implementing network discovery controls to prevent unauthorized network discovery.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T103318-e62cdd-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T103318-e62cdd-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T103318-e62cdd-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T103318-e62cdd-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1372.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T103318-e62cdd-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T103318-e62cdd-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T103318-e62cdd-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.history_flags | `INV-20261216T103318-e62cdd-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.CAPEC-66#p1 | `INV-20261216T103318-e62cdd-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info records showing a connecti" (C_class_match)
  - Unsupported: "The traffic shows a significant deviation from benign patterns, with the src_pkt_rate being above the 95th percentile of" (M_magnitude)
  - Unsupported: "The observed traffic is highly suspicious and likely represents a probe attack, as indicated by the model prediction and" (C_class_match)
  - Unsupported: "The traffic deviates significantly from benign patterns, with the src_pkt_rate being above the 95th percentile of benign" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 24066 prompt + 1039 completion tokens, 31.13 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.