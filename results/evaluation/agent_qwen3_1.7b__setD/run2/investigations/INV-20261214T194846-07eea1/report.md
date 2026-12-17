# Incident report: case C220096

- Investigation ID: `INV-20261214T194846-07eea1` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of REJ, which is consistent with probe attacks as described in MITRE ATT&CK T1046 and MITRE CAPEC-300. [E01.class_profile_conn_state, E02.prediction, E03.explanation, E04.ZEEK-CONN-STATE-REJ#p1]
2. The traffic involves a probe to port 1685, with a high packet rate and a low packet ratio, which aligns with the characteristics of probe attacks. [E01.dst_pkts, E01.src_pkt_rate, E01.pkt_ratio_dst_src, E01.class_profile_dst_port]
3. The traffic is predicted as a probe attack with a high confidence score (0.9932) by the detector, but the evidence is insufficient to definitively confirm an attack due to potential false positives. [E02.prediction, E03.shap_conn_state_REJ, E03.shap_dst_port, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic matches the behavior of a probe attack, as indicated by the detector's prediction and the Zeek connection state REJ. [E04.ZEEK-CONN-STATE-REJ#p1, E05.ATTACK-T1046#p1, E02.prediction, E03.explanation, E03.shap_conn_state_REJ]
2. The traffic characteristics, such as the high packet rate and the specific port used, are consistent with the mechanism of probe attacks, but the evidence is insufficient to definitively confirm an attack due to potential false positives. [E05.ATTACK-T1046#p1, E05.CAPEC-300#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a false positive within the benign range, as the traffic characteristics are within the normal range of benign traffic.
2. The traffic could be a legitimate probe to a service, as the traffic is within the normal range of benign traffic and the connection state is REJ.

## Uncertainty

The evidence is insufficient to definitively confirm an attack due to potential false positives in the probe class. The traffic characteristics are within the normal range of benign traffic, making the evidence conflicting. The detector's prediction is strong, but the evidence does not conclusively prove an attack.

## Limitations

1. The evidence is insufficient to definitively confirm an attack due to potential false positives in the probe class.
2. The traffic characteristics are within the normal range of benign traffic, making the evidence conflicting.

## Recommended response

Monitor the traffic for any changes in behavior, and consider further analysis to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T194846-07eea1-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E02.prediction | `INV-20261214T194846-07eea1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9932, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T194846-07eea1-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9932, "sum_of_all_contributions": 0.7932,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T194846-07eea1-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.dst_pkts | `INV-20261214T194846-07eea1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T194846-07eea1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1750.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T194846-07eea1-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.class_profile_dst_port | `INV-20261214T194846-07eea1-T01` | class_profile | {"field": "dst_port", "observed": 1685, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E03.shap_conn_state_REJ | `INV-20261214T194846-07eea1-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261214T194846-07eea1-T03` | explanation | {"feature": "dst_port", "value": 1685, "contribution": 0.0555, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T194846-07eea1-T03` | explanation | {"feature": "src_pkt_rate", "value": 1750.0, "contribution": 0.056, "direction": "supports", "explained_class": "probe"} |
| E05.ATTACK-T1046#p1 | `INV-20261214T194846-07eea1-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.CAPEC-300#p1 | `INV-20261214T194846-07eea1-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_proto | `INV-20261214T194846-07eea1-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a connection state of REJ, which is consistent with probe attacks as described in MITRE ATT&CK T104" (K_knowledge, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16138 prompt + 1262 completion tokens, 29.05 s total (0.484 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.