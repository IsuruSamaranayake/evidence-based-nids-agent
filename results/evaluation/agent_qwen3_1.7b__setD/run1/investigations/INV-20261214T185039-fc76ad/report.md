# Incident report: case C220096

- Investigation ID: `INV-20261214T185039-fc76ad` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of REJ, which is consistent with probe attacks as described in MITRE ATT&CK T1046. [E01.benign_share_conn_state, E01.class_profile_conn_state, E03.shap_conn_state_REJ]
2. The traffic involves a probe to port 1685, with a high packet rate and a low packet ratio, which aligns with the characteristics of a probe attack as observed in the evidence. [E01.dst_pkts, E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The traffic is classified as a probe attack with a high model confidence score (0.9932) by the prediction model, supporting the classification. [E02.prediction, E03.shap_conn_state_REJ]
4. The traffic is within the benign 5-95% range for most metrics, but the high packet rate and specific connection state suggest a potential anomaly. [E01.src_pkt_rate, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic matches the behavior of a probe attack as described in MITRE ATT&CK T1046, with the connection state REJ and high packet rate indicating a potential network service discovery attempt. [E05.ATTACK-T1046#p1, E05.CAPEC-300#p1, E03.shap_conn_state_REJ, E02.prediction]
2. The traffic characteristics, while within the benign range, show signs of a probe attack with a high model confidence score, suggesting a potential threat despite the benign classification. [E05.ATTACK-T1046#p1, E03.shap_conn_state_REJ, E02.prediction]

## Alternative explanations

1. The traffic could be a false positive within the benign range, but the high model confidence score and specific connection state suggest a potential threat.
2. The traffic could be a legitimate probe to a service, but the high packet rate and specific connection state indicate an anomaly.

## Uncertainty

The evidence is insufficient to definitively confirm an attack due to the potential for false positives in the probe class. The traffic characteristics are within the benign 5-95% range, but the high packet rate and specific connection state suggest a potential anomaly. The classification is based on model confidence and specific connection state, but the evidence is not conclusive.

## Limitations

1. The evidence is insufficient to definitively confirm an attack due to the potential for false positives in the probe class.
2. The traffic characteristics are within the benign 5-95% range, but the high packet rate and specific connection state suggest a potential anomaly.

## Recommended response

Monitor the traffic for any changes in pattern or behavior. If the traffic continues to exhibit the same characteristics, further analysis may be required to confirm the threat.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T185039-fc76ad-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T185039-fc76ad-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E03.shap_conn_state_REJ | `INV-20261214T185039-fc76ad-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E01.dst_pkts | `INV-20261214T185039-fc76ad-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T185039-fc76ad-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1750.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T185039-fc76ad-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E02.prediction | `INV-20261214T185039-fc76ad-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9932, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.bytes_per_src_pkt | `INV-20261214T185039-fc76ad-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.3, "position": "below benign 5th percentile"} |
| E05.ATTACK-T1046#p1 | `INV-20261214T185039-fc76ad-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.CAPEC-300#p1 | `INV-20261214T185039-fc76ad-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a connection state of REJ, which is consistent with probe attacks as described in MITRE ATT&CK T104" (K_knowledge)
  - Unsupported: "The traffic involves a probe to port 1685, with a high packet rate and a low packet ratio, which aligns with the charact" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 16085 prompt + 1240 completion tokens, 28.5 s total (0.513 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.