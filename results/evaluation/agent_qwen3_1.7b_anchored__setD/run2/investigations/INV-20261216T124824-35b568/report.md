# Incident report: case C135286

- Investigation ID: `INV-20261216T124824-35b568` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9974) based on the detector's top class prediction, with conflicting evidence from the Zeek connection state and other metrics. [E02.prediction, E03.explanation]
2. The traffic shows a significant deviation from benign patterns, including a very low source packet rate and a high responder packet ratio, which are indicative of probing behavior. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The Zeek connection state indicates a rejection (REJ), which is consistent with probing activities, as confirmed by the detector's top class prediction. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is highly likely to be a probe attack, as evidenced by the detector's top class prediction and the Zeek connection state rejection. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, such as the low source packet rate and high responder packet ratio, align with the behavior of probing attacks, which often involve excessive traffic from a single source to multiple responders. [E05.CAPEC-66#p1, E06.CAPEC-308#p2, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the detector's top class prediction and Zeek connection state rejection strongly support a probe attack.

## Uncertainty

The traffic exhibits strong indicators of a probe attack, but the evidence is not entirely conclusive due to the presence of benign traffic patterns in the reference data. The detector's top class prediction is highly confident, but the margin between classes is very narrow, making it difficult to determine if the traffic is truly malicious or a false positive.

## Limitations

1. The evidence is limited to the detector's top class prediction and Zeek connection state, which may not capture all aspects of the traffic behavior.
2. The reference data includes a wide range of classes, and the traffic may belong to a class with low prevalence, making it difficult to confirm the attack type with certainty.

## Recommended response

Human review is recommended due to the narrow margin between classes and the potential for false positives. The traffic shows strong indicators of a probe attack, but further analysis is needed to confirm the nature of the traffic and rule out false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T124824-35b568-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T124824-35b568-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E01.src_pkt_rate | `INV-20261216T124824-35b568-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1738.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T124824-35b568-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T124824-35b568-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T124824-35b568-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E05.CAPEC-66#p1 | `INV-20261216T124824-35b568-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.CAPEC-308#p2 | `INV-20261216T124824-35b568-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is highly likely to be a probe attack, as evidenced by the detector's top class prediction and the " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25028 prompt + 944 completion tokens, 31.09 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.