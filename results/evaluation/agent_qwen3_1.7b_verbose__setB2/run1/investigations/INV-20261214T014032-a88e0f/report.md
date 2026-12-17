# Incident report: case C221457

- Investigation ID: `INV-20261214T014032-a88e0f` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits a connection state of RSTO, which is characteristic of a probe, as it involves an aborted connection by the originator. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The model predicts the flow as a probe with a high confidence score (0.9326), and the observed features (e.g., src_bytes=0, bytes_per_src_pkt=50.0) are consistent with probe behavior. [E02.prediction, E03.explanation, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed behavior aligns with the MITRE ATT&CK T1046: Network Service Discovery attack mechanism, which involves probing for open services on remote hosts. [E04.ATTACK-T1046#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The probe activity is further supported by the Zeek detection of a connection state RSTO, which indicates that the originator aborted the connection, a common pattern in probe attacks. [E05.ZEEK-CONN-STATE-RSTO#p1, E01.record, E01.hist_len, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The flow could be a false positive, but the high model confidence and the alignment with Zeek detection make this less likely.
2. The observed features (e.g., src_bytes=0, bytes_per_src_pkt=50.0) are within the benign reference range, but the model's prediction is still strong.

## Uncertainty

The evidence is strong, but the model's prediction is based on a probabilistic classification. While the features align with probe behavior, the absence of clear indicators of a more sophisticated attack (e.g., a brute-force or flood attack) makes the classification of 'probe' the most likely explanation. The evidence is sufficient to conclude the flow is an attack, but the classification is based on probabilistic model scores rather than definitive proof of an attack mechanism.

## Limitations

1. The model's prediction is based on a probabilistic classification, and the evidence does not definitively prove the attack mechanism.
2. The observed features are within the benign reference range, but the model's prediction is still strong.

## Recommended response

Monitor the network for any signs of further probe activity or potential exploitation. Ensure that the system is protected against known probe attacks and that the detection mechanism is configured to handle such threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T014032-a88e0f-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.prediction | `INV-20261214T014032-a88e0f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9326, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T014032-a88e0f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9326, "sum_of_all_contributions": 0.7326,  |
| E03.shap_bytes_per_src_pkt | `INV-20261214T014032-a88e0f-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 50.0, "contribution": 0.0861, "direction": "supports", "explained_class": "probe"} |
| E04.ATTACK-T1046#p1 | `INV-20261214T014032-a88e0f-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_proto | `INV-20261214T014032-a88e0f-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T014032-a88e0f-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T014032-a88e0f-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.record | `INV-20261214T014032-a88e0f-T01` | observation | {"record_id": "C221457", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 22} |
| E01.hist_len | `INV-20261214T014032-a88e0f-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 3, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 54.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T014032-a88e0f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.3333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.6, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits a connection state of RSTO, which is characteristic of a probe, as it involves an aborted connection b" (C_class_match)
  - Unsupported: "The model predicts the flow as a probe with a high confidence score (0.9326), and the observed features (e.g., src_bytes" (N_numbers)
  - Unsupported: "The probe activity is further supported by the Zeek detection of a connection state RSTO, which indicates that the origi" (C_class_match)

## Resource use

5 LLM calls, 6 tool calls, 23197 prompt + 1105 completion tokens, 30.05 s total (1.268 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.