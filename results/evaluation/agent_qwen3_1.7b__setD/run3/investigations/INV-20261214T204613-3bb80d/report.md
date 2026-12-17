# Incident report: case C220096

- Investigation ID: `INV-20261214T204613-3bb80d` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of REJ, which is consistent with probe attacks as described in MITRE ATT&CK T1046 and MITRE CAPEC-300. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The traffic involves a probe to port 1685, with a high src_pkt_rate and a low dst_pkt_rate, which aligns with the behavior of probe attacks. [E01.dst_pkts, E01.src_pkts, E01.src_pkt_rate]
3. The Zeek connection state detection indicates a rejection, which is a key characteristic of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the Zeek connection state detection and the classifier's prediction. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, such as the high src_pkt_rate and the REJ connection state, are within the benign range, but the classifier's prediction is strong, suggesting a potential attack. [E05.ATTACK-T1046#p1, E05.CAPEC-300#p1, E01.src_pkt_rate, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a false positive in the probe class, as the characteristics are within the benign range.
2. The traffic could be a legitimate probe to a specific service, but the high src_pkt_rate and REJ connection state are suspicious.

## Uncertainty

The evidence is insufficient to definitively confirm an attack due to the potential for false positives in the probe class. The traffic characteristics are within the benign range, but the classifier's prediction is strong, making it difficult to determine the exact nature of the traffic.

## Limitations

1. The evidence does not provide enough information to conclusively determine if the traffic is an attack or a false positive.
2. The traffic characteristics are within the benign range, but the classifier's prediction is strong, which could indicate a potential attack.

## Recommended response

Monitor the traffic for any changes in behavior, and consider further analysis to confirm if the traffic is an attack or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T204613-3bb80d-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T204613-3bb80d-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261214T204613-3bb80d-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T204613-3bb80d-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.dst_pkts | `INV-20261214T204613-3bb80d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T204613-3bb80d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T204613-3bb80d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1750.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T204613-3bb80d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T204613-3bb80d-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.prediction | `INV-20261214T204613-3bb80d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9932, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T204613-3bb80d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9932, "sum_of_all_contributions": 0.7932,  |
| E05.ATTACK-T1046#p1 | `INV-20261214T204613-3bb80d-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.CAPEC-300#p1 | `INV-20261214T204613-3bb80d-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_proto | `INV-20261214T204613-3bb80d-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a connection state of REJ, which is consistent with probe attacks as described in MITRE ATT&CK T104" (K_knowledge)
  - Unsupported: "The traffic involves a probe to port 1685, with a high src_pkt_rate and a low dst_pkt_rate, which aligns with the behavi" (N_numbers)
  - Unsupported: "The Zeek connection state detection indicates a rejection, which is a key characteristic of probe attacks." (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the Zeek connection state detection and the clas" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16152 prompt + 1185 completion tokens, 27.95 s total (0.423 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.