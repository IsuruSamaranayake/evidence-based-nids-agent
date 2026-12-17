# Incident report: case C064512

- Investigation ID: `INV-20261213T171816-83e330` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The observed connection state is REJ (Rejected), which is consistent with probe attacks that attempt to discover network services and ports. [E01.record, E01.class_profile_conn_state]
2. The traffic exhibits a short duration and low packet rate, which are typical characteristics of probe attacks that aim to gather information about network services. [E01.duration, E01.src_pkt_rate]
3. The traffic shows a high share of benign reference flows in terms of protocol and service, but the connection state is REJ, indicating a probe attempt to fingerprint the network. [E01.benign_share_proto, E01.benign_share_service]

## Security interpretation

1. The observed behavior aligns with a probe attack, as indicated by the detector's prediction and the evidence supporting network service discovery and port scanning. [E05.CAPEC-308#p2, E05.CAPEC-300#p1, E02.prediction, E03.explanation]
2. The probe attack is further supported by the historical data and the connection state, which are typical indicators of network service discovery and fingerprinting. [E05.CAPEC-308#p2, E05.CAPEC-300#p1, E01.history_flags, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports a probe attack.
2. The traffic could be a legitimate network service discovery, but the connection state and other metrics are inconsistent with normal use.

## Uncertainty

The evidence is strong, but the traffic is short in duration and the connection state is REJ, which are typical of probe attacks. However, the traffic could be a false positive, and further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The traffic is short in duration, which could make it difficult to determine the full context of the attack.
2. The evidence is limited to the observed traffic and does not include additional data that could confirm the attack.

## Recommended response

Monitor the traffic for any further activity and consider additional analysis to confirm the nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T171816-83e330-T01` | observation | {"record_id": "C064512", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 12572} |
| E01.class_profile_conn_state | `INV-20261213T171816-83e330-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.duration | `INV-20261213T171816-83e330-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261213T171816-83e330-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 883.4, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.3, "position": "within benign 5-95% range"} |
| E01.benign_share_proto | `INV-20261213T171816-83e330-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261213T171816-83e330-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E05.CAPEC-308#p2 | `INV-20261213T171816-83e330-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.CAPEC-300#p1 | `INV-20261213T171816-83e330-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.prediction | `INV-20261213T171816-83e330-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T171816-83e330-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E01.history_flags | `INV-20261213T171816-83e330-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 22643 prompt + 1015 completion tokens, 27.92 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.