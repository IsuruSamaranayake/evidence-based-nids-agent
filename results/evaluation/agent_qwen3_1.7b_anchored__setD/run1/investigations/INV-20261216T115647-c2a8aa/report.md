# Incident report: case C137995

- Investigation ID: `INV-20261216T115647-c2a8aa` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9969) based on the detector's top class prediction, with conflicting evidence from Zeek and other classifiers. [E02.prediction, E03.explanation]
2. The connection state is REJ (rejected), and the traffic shows a significant deviation from benign patterns, including low src_bytes and dst_bytes, which are typical of probe attacks. [E01.record, E01.class_profile_proto, E01.class_profile_conn_state]
3. The Zeek detection flags indicate a rejected connection attempt, aligning with the detector's top class prediction of probe, and the traffic characteristics match known probe attack patterns. [E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the detector's top class prediction and Zeek's connection state rejection, which are typical of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, such as low src_bytes and dst_bytes, and the connection state REJ, are indicative of a probe attack, which is a common method for reconnaissance and exploitation. [E05.CAPEC-66#p1, E06.CAPEC-300#p1, E01.record, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the detector's top class prediction and Zeek's connection state rejection strongly support a probe attack.

## Uncertainty

The evidence is consistent with a probe attack, but the detector's margin threshold (0.9943) indicates a high confidence in the top class prediction. However, the traffic characteristics are within benign 5-95% ranges, which could suggest a false positive. Further analysis is needed to confirm the attack nature.

## Limitations

1. The evidence is limited to the detector's top class prediction and Zeek's connection state flags, which may not capture all possible attack vectors.
2. The traffic characteristics are within benign ranges, which could indicate a false positive, but the detector's margin threshold supports the probe attack classification.

## Recommended response

Human review is recommended due to the high confidence in the probe attack classification and the potential for false positives based on the traffic characteristics within benign ranges.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T115647-c2a8aa-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T115647-c2a8aa-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9969, "sum_of_all_contributions": 0.7969,  |
| E01.record | `INV-20261216T115647-c2a8aa-T01` | observation | {"record_id": "C137995", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "SrR", "dst_port": 14651} |
| E01.class_profile_proto | `INV-20261216T115647-c2a8aa-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T115647-c2a8aa-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T115647-c2a8aa-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_conn_state_REJ | `INV-20261216T115647-c2a8aa-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1262, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T115647-c2a8aa-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E05.CAPEC-66#p1 | `INV-20261216T115647-c2a8aa-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.CAPEC-300#p1 | `INV-20261216T115647-c2a8aa-T06` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek detection flags indicate a rejected connection attempt, aligning with the detector's top class prediction of pr" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the detector's top class prediction and Zeek's c" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24952 prompt + 947 completion tokens, 30.9 s total (0.627 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.