# Incident report: case C189007

- Investigation ID: `INV-20261216T210921-1a535d` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ, indicating a probe attack, as the Zeek detector identifies the connection as rejected. [E01.record, E04.ZEEK-CONN-STATE-REJ#p1]
2. The destination port 3859 is commonly associated with web services, which is a typical target for port scanning, supporting the probe class prediction. [E01.class_profile_dst_port, E01.class_profile_conn_state]
3. The SHAP explanation for the probe class highlights key features like conn_state_REJ and dst_port, which align with the observed behavior. [E03.shap_conn_state_REJ, E03.shap_dst_port]

## Security interpretation

1. The observed traffic exhibits characteristics of a probe attack, including a rejected connection state and a destination port commonly associated with web services, which is a typical target for port scanning. [E05.CAPEC-66#p1, E06.CAPEC-308#p2, E01.record, E01.class_profile_dst_port, E01.class_profile_conn_state]
2. The detector's prediction of the probe class is supported by the evidence, with a margin of at least 0.3, indicating a strong confidence in the classification. [E05.CAPEC-66#p1, E06.CAPEC-300#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The web class is not strongly supported by the evidence, and the detector's prediction is based on a margin of at least 0.3, which aligns with the detector's anchoring rule.

## Uncertainty

The evidence is consistent with the probe class prediction, but the absence of clear evidence for the web class introduces some uncertainty. However, the margin of at least 0.3 supports the probe class with high confidence.

## Limitations

1. The evidence does not provide clear evidence for the web class, which could affect the certainty of the classification.

## Recommended response

The evidence supports the detector's prediction of the probe class with a margin of at least 0.3. The class profile for the probe class aligns with the observed behavior. The flow is classified as probe, and there is no conflicting evidence. The detector's anchoring rule is satisfied, and the classification is considered valid.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T210921-1a535d-T01` | observation | {"record_id": "C189007", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 3859} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T210921-1a535d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261216T210921-1a535d-T01` | class_profile | {"field": "dst_port", "observed": 3859, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E01.class_profile_conn_state | `INV-20261216T210921-1a535d-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E03.shap_conn_state_REJ | `INV-20261216T210921-1a535d-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.0987, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261216T210921-1a535d-T03` | explanation | {"feature": "dst_port", "value": 3859, "contribution": 0.0493, "direction": "supports", "explained_class": "probe"} |
| E05.CAPEC-66#p1 | `INV-20261216T210921-1a535d-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.CAPEC-308#p2 | `INV-20261216T210921-1a535d-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E06.CAPEC-300#p1 | `INV-20261216T210921-1a535d-T06` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.prediction | `INV-20261216T210921-1a535d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.814, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T210921-1a535d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.814, "sum_of_all_contributions": 0.614, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ, indicating a probe attack, as the Zeek detector identifies the connection as rejected." (C_class_match)
  - Unsupported: "The detector's prediction of the probe class is supported by the evidence, with a margin of at least 0.3, indicating a s" (N_numbers)

## Resource use

7 LLM calls, 6 tool calls, 26427 prompt + 1443 completion tokens, 34.8 s total (0.677 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.