# Incident report: case C064512

- Investigation ID: `INV-20261213T164542-2aa180` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ, which is consistent with probe attacks that typically involve requests to a server that are not responding. [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The observed destination port 12572 and the absence of a service indicate a probe attack, as these are common characteristics of probe attempts to discover services. [E01.dst_pkts, E01.class_profile_dst_port]
3. The detector predicts a probe attack with a high confidence score (0.9971), and the explanation attributes the traffic to probe behavior. [E02.prediction, E03.explanation]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as it involves a connection state of REJ and a destination port that is not associated with a known service. [E05.CAPEC-308#p2, E05.ATTACK-T1046#p1, E01.duration, E01.class_profile_dst_port]
2. The high confidence score from the detector and the explanation align with the known behavior of probe attacks, which often involve non-responding requests to discover services. [E05.CAPEC-300#p1, E05.ATTACK-T1046#p1, E02.prediction, E03.shap_conn_state_REJ]

## Alternative explanations

1. The traffic does not show signs of brute force or flood attacks, as the packet rates and byte counts are within benign ranges.
2. The absence of HTTP methods and status errors further supports the classification as a probe attack rather than a web-based attack.

## Uncertainty

The evidence is strong and consistent with a probe attack, but there is no direct evidence of the specific type of probe (e.g., DNS, HTTP, or other). The detector's confidence is high, but the explanation is based on model behavior rather than real-world cause. The traffic does not show signs of more complex attacks like brute force or flood, which would have been indicated by different patterns in the data.

## Limitations

1. The evidence does not provide direct evidence of the specific type of probe attack, only that it is a probe.
2. The traffic does not show signs of a web-based attack, which would have been indicated by more complex patterns in the data.

## Recommended response

Monitor the traffic for any potential exploitation of the discovered services. Ensure that the network infrastructure is protected against potential vulnerabilities associated with probe attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261213T164542-2aa180-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261213T164542-2aa180-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.dst_pkts | `INV-20261213T164542-2aa180-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261213T164542-2aa180-T01` | class_profile | {"field": "dst_port", "observed": 12572, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E02.prediction | `INV-20261213T164542-2aa180-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T164542-2aa180-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E05.CAPEC-308#p2 | `INV-20261213T164542-2aa180-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.ATTACK-T1046#p1 | `INV-20261213T164542-2aa180-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.duration | `INV-20261213T164542-2aa180-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E05.CAPEC-300#p1 | `INV-20261213T164542-2aa180-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.shap_conn_state_REJ | `INV-20261213T164542-2aa180-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 16464 prompt + 1143 completion tokens, 27.97 s total (0.424 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.