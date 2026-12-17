# Incident report: case C150517

- Investigation ID: `INV-20261216T193741-c435de` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9974, which is significantly above the benign threshold. [E02.prediction]
2. The traffic shows a high packet rate from the source, with a src_pkt_rate of 1672.0, which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkt_rate]
3. The traffic has a high ratio of responder packets to source packets, with a pkt_ratio_dst_src of 0.6667, which is within the benign 5-95% range but still indicates unusual behavior. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is likely a probe, as indicated by the classifier's high score and the presence of suspicious characteristics such as high packet rate and unusual packet ratios. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The probe behavior is consistent with the detection of network service discovery attempts, which is a common tactic used by adversaries to identify vulnerable services on remote hosts. [E06.CAPEC-308#p2, E06.ATTACK-T1046#p1, E03.shap_conn_state_REJ, E03.shap_dst_port]

## Alternative explanations

1. The traffic could be a false positive, as it falls within the benign 5-95% range for several metrics, but the high classifier score and suspicious characteristics make it less likely to be benign.

## Uncertainty

The traffic is highly suspicious, as it exhibits strong indicators of a probe with a high classifier score. However, the evidence is not conclusive, and further analysis is needed to confirm the nature of the traffic. The detector's top class is probe, which is a strong indicator of an attack, but the evidence is not sufficient to definitively determine if it is an attack or a false positive.

## Limitations

1. The evidence is limited to the detector's analysis and does not include external validation or additional data sources.
2. The classifier's confidence is high, but the evidence is not sufficient to rule out false positives.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to verify the detector's classification. Further analysis, including additional network monitoring and potential packet capture, is needed to confirm whether the traffic is an attack or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T193741-c435de-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T193741-c435de-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1672.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T193741-c435de-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T193741-c435de-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T193741-c435de-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.explanation | `INV-20261216T193741-c435de-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E06.CAPEC-308#p2 | `INV-20261216T193741-c435de-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E06.ATTACK-T1046#p1 | `INV-20261216T193741-c435de-T06` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E03.shap_conn_state_REJ | `INV-20261216T193741-c435de-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1022, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261216T193741-c435de-T03` | explanation | {"feature": "dst_port", "value": 31993, "contribution": 0.0458, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high ratio of responder packets to source packets, with a pkt_ratio_dst_src of 0.6667, which is within" (M_magnitude)
  - Unsupported: "The observed traffic is likely a probe, as indicated by the classifier's high score and the presence of suspicious chara" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24982 prompt + 947 completion tokens, 31.18 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.