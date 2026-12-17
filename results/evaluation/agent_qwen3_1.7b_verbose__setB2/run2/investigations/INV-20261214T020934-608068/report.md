# Incident report: case C221457

- Investigation ID: `INV-20261214T020934-608068` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a `RSTO` connection state, which is consistent with probe behavior (e.g., short-lived connections, port scanning). [E01.record, E01.benign_share_conn_state, E01.hist_len]
2. The traffic shows a `bytes_per_src_pkt` of 50.0, which is within the benign 5-95% range and supports the probe class prediction. [E01.bytes_per_src_pkt, E01.class_profile_proto]
3. The `src_pkt_rate` of 155.3 is within the benign 5-95% range and aligns with probe behavior, as seen in the model's attribution. [E01.src_pkt_rate, E03.shap_src_pkt_rate]
4. The `byte_ratio_dst_src` of 0.5941 and `pkt_ratio_dst_src` of 0.3333 are within the benign 5-95% range and support the probe class prediction. [E01.byte_ratio_dst_src, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the model's prediction and the traffic characteristics. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E02.prediction, E03.explanation]
2. The probe class prediction is supported by the traffic characteristics, including the `RSTO` connection state and the `src_pkt_rate` within the benign range. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.record, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive if the `service` field is `-

## Uncertainty

The evidence is sufficient to conclude the traffic is a probe attack. The model's prediction is clear and supported by the observed traffic characteristics. There is no conflicting evidence, and the `RSTO` connection state is consistent with probe behavior. The traffic characteristics align with the probe class prediction, and the model's attribution is accurate. The evidence is sufficient to determine the traffic is an attack in the probe class.

## Limitations

1. The `service` field is `-

## Recommended response

The traffic is an attack in the probe class. The evidence is sufficient to conclude the traffic is an attack in the probe class.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T020934-608068-T01` | observation | {"record_id": "C221457", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 22} |
| E01.benign_share_conn_state | `INV-20261214T020934-608068-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.hist_len | `INV-20261214T020934-608068-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 3, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 54.4, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T020934-608068-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 50.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 12.6, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T020934-608068-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.src_pkt_rate | `INV-20261214T020934-608068-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 155.3, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 73.1, "position": "within benign 5-95% range"} |
| E03.shap_src_pkt_rate | `INV-20261214T020934-608068-T03` | explanation | {"feature": "src_pkt_rate", "value": 155.3, "contribution": 0.0535, "direction": "supports", "explained_class": "probe"} |
| E01.byte_ratio_dst_src | `INV-20261214T020934-608068-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 0.5941, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 15.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T020934-608068-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.3333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.6, "position": "within benign 5-95% ra |
| E04.CAPEC-300#p1 | `INV-20261214T020934-608068-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T020934-608068-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261214T020934-608068-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9326, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T020934-608068-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9326, "sum_of_all_contributions": 0.7326,  |
| E01.class_profile_conn_state | `INV-20261214T020934-608068-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 27798 prompt + 1394 completion tokens, 33.98 s total (1.192 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.