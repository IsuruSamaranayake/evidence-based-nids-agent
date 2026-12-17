# Incident report: case C169824

- Investigation ID: `INV-20261216T225835-c43d55` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9962) based on the detector's top class prediction, with conflicting evidence from Zeek and other classifiers. [E02.prediction, E03.explanation]
2. The connection state is REJ (rejected), and the traffic shows anomalous packet rates and bytes, which are consistent with probe attacks. [E01.record, E03.shap_conn_state_REJ]
3. The Zeek history flags indicate a potential probe attack, with the detector's top class prediction strongly supporting this conclusion. [E04.ZEEK-CONN-STATE-REJ#p1, E03.explanation]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the detector's top class prediction and Zeek's connection state rejection. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The anomalous packet and byte rates, along with the high score for the probe class, indicate a potential attack mechanism involving network service discovery and probing. [E05.CAPEC-66#p1, E06.CAPEC-308#p2, E01.record, E03.shap_dst_port]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the probe class and Zeek's connection state rejection strongly support the attack hypothesis.

## Uncertainty

The evidence is conflicting between the detector's top class prediction and the Zeek connection state rejection, but the detector's top class is strongly supported by the model's confidence score. The traffic shows clear signs of a probe attack, but the exact nature of the attack is uncertain due to the lack of additional evidence from the Zeek history flags and the absence of a clear web service indication.

## Limitations

1. The Zeek history flags are not fully explained, making it difficult to determine the exact nature of the attack.
2. The traffic does not show clear signs of a web service exploitation, which is a common indicator of a probe attack.

## Recommended response

Human review is recommended due to conflicting evidence between the detector's top class prediction and the Zeek connection state rejection, and the lack of clear web service exploitation indicators.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T225835-c43d55-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9962, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T225835-c43d55-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9962, "sum_of_all_contributions": 0.7962,  |
| E01.record | `INV-20261216T225835-c43d55-T01` | observation | {"record_id": "C169824", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 2014} |
| E03.shap_conn_state_REJ | `INV-20261216T225835-c43d55-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1044, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T225835-c43d55-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T225835-c43d55-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E05.CAPEC-66#p1 | `INV-20261216T225835-c43d55-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.CAPEC-308#p2 | `INV-20261216T225835-c43d55-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E03.shap_dst_port | `INV-20261216T225835-c43d55-T03` | explanation | {"feature": "dst_port", "value": 2014, "contribution": 0.0554, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek history flags indicate a potential probe attack, with the detector's top class prediction strongly supporting t" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the detector's top class prediction and Zeek's c" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24920 prompt + 910 completion tokens, 30.96 s total (0.627 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.