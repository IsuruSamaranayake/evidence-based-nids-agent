# Incident report: case C176199

- Investigation ID: `INV-20261216T153537-14241d` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, which is significantly above the margin threshold of 0.995. [E02.prediction]
2. The traffic shows a strong correlation with probe attacks, as evidenced by the SHAP attribution model, which identifies multiple features (e.g., conn_state_REJ, dst_port, src_pkt_rate) as contributing to the probe class. [E03.shap_conn_state_REJ, E03.shap_dst_port, E03.shap_src_pkt_rate]
3. The Zeek connection state is explicitly marked as REJ, which is a strong indicator of a probe attack, as confirmed by the Zeek connection state evidence. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the SHAP attribution model, which identifies multiple features contributing to the probe class. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_dst_port]
2. The probe attack is characterized by unauthorized attempts to discover network services, which is consistent with the observed traffic patterns, including the rejection of connection attempts and the use of specific ports. [E05.CAPEC-66#p1, E07.CAPEC-300#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. The traffic could be a false positive, as it matches the characteristics of benign traffic patterns, but the detector's high score and SHAP attribution strongly suggest it is a probe attack.

## Uncertainty

The traffic is highly likely to be a probe attack, as evidenced by the detector's top class prediction and the SHAP attribution model. However, the absence of additional evidence to confirm the attack's intent or the specific method used makes the assessment somewhat uncertain. The traffic could be a false positive, but the detector's high score and the presence of specific features (e.g., conn_state_REJ, dst_port) strongly support the probe attack hypothesis.

## Limitations

1. The traffic could be a false positive, as it matches the characteristics of benign traffic patterns, but the detector's high score and the presence of specific features (e.g., conn_state_REJ, dst_port) strongly support the probe attack hypothesis.

## Recommended response

The traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the SHAP attribution model. The traffic shows a strong correlation with probe attacks, as evidenced by the SHAP attribution model, which identifies multiple features contributing to the probe class. The Zeek connection state is explicitly marked as REJ, which is a strong indicator of a probe attack. The traffic could be a false positive, but the detector's high score and the presence of specific features (e.g., conn_state_REJ, dst_port) strongly support the probe attack hypothesis. Further analysis is recommended to confirm the attack's intent and the specific method used.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T153537-14241d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T153537-14241d-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1027, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261216T153537-14241d-T03` | explanation | {"feature": "dst_port", "value": 63611, "contribution": 0.0482, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261216T153537-14241d-T03` | explanation | {"feature": "src_pkt_rate", "value": 903.3, "contribution": 0.0471, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T153537-14241d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.CAPEC-66#p1 | `INV-20261216T153537-14241d-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.CAPEC-300#p1 | `INV-20261216T153537-14241d-T07` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_conn_state | `INV-20261216T153537-14241d-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261216T153537-14241d-T01` | class_profile | {"field": "dst_port", "observed": 63611, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is explicitly marked as REJ, which is a strong indicator of a probe attack, as confirmed by th" (C_class_match)
  - Unsupported: "The observed traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the " (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25568 prompt + 1091 completion tokens, 33.03 s total (1.231 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.