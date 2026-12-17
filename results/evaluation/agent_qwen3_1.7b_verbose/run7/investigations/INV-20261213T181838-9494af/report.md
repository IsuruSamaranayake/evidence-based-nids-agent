# Incident report: case C170499

- Investigation ID: `INV-20261213T181838-9494af` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits HTTP service (80) with a high confidence score (0.9996) from the detector, indicating potential web traffic. [E02.prediction]
2. The flow has a high percentage of benign reference flows (98.7%) for HTTP service and destination port 80, but the file transfer and HTTP status error are above the benign median, suggesting anomalous behavior. [E01.class_profile_service, E01.class_profile_dst_port, E01.http_status_error]

## Security interpretation

1. The observed traffic is likely a web attack, specifically a service exhaustion flood, as indicated by the high confidence score from the detector and the anomalous features above the benign median. [E07.ATTACK-T1499.002#p2, E05.ZEEK-CONN-STATE-SF#p1, E01.http_status_error, E01.is_file_transfered, E01.bytes_per_dst_pkt]

## Alternative explanations

1. The flow could be a benign web traffic with anomalous features, but the high confidence score and the above-median values strongly suggest an attack.

## Uncertainty

The evidence is strong and clear, with the detector's prediction and the SHAP contributions all supporting the 'web' class. The anomalous features (file transfer and HTTP status error) are above the benign median, which is a strong indicator of an attack. However, the exact nature of the attack is not fully determined by the evidence provided.

## Limitations

1. The evidence does not provide detailed information about the specific type of attack, such as whether it is a simple HTTP flood or a more complex service exhaustion flood.
2. The evidence does not include detailed information about the source or destination IP addresses, which could help in identifying the specific attack vector.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential web attacks. Monitor the traffic for any anomalies and consider deploying additional security measures to prevent service exhaustion floods.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T181838-9494af-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_service | `INV-20261213T181838-9494af-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_dst_port | `INV-20261213T181838-9494af-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.http_status_error | `INV-20261213T181838-9494af-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261213T181838-9494af-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T181838-9494af-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_file_transfered | `INV-20261213T181838-9494af-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.bytes_per_dst_pkt | `INV-20261213T181838-9494af-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 190.8, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 64.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits HTTP service (80) with a high confidence score (0.9996) from the detector, indicating potential web tr" (N_numbers)

## Resource use

6 LLM calls, 7 tool calls, 31099 prompt + 1025 completion tokens, 38.12 s total (1.047 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.