# Incident report: case C165933

- Investigation ID: `INV-20261216T013030-c807ed` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C165933 exhibits UDP protocol with connection state S0 (no reply) and duration 286.2 seconds, exceeding benign 95th percentile thresholds for duration and source bytes (79,000). [E01.record, E01.duration, E01.src_bytes, E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts flood with 99.61% confidence, supported by SHAP contributions from duration (286.2s), source packets (126), and source bytes (79,000). [E02.prediction, E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where adversaries overwhelm bandwidth via high-volume UDP traffic without expected replies. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.class_profile_dst_port, E01.dst_pkts]

## Alternative explanations

1. Benign SSH connections (port 22) with long durations are rare but possible (benign share 0.0 for port 22), though the high byte counts and no response contradict normal SSH behavior.

## Uncertainty

The flow uses port 22 (SSH) which is typically TCP, but UDP SSH is possible. The absence of responder traffic (dst_pkts=0) aligns with flood behavior but requires confirmation of SSH protocol misuse. Confidence is high (99.61% detector score) but port 22 usage in UDP is atypical for benign flows (benign share 0.0).

## Limitations

1. No explicit SSH handshake data to confirm protocol misuse
2. UDP flood attacks on port 22 are uncommon in benign traffic

## Recommended response

Block UDP traffic to port 22 and monitor for sustained high-volume traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T013030-c807ed-T01` | observation | {"record_id": "C165933", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.duration | `INV-20261216T013030-c807ed-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T013030-c807ed-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T013030-c807ed-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.prediction | `INV-20261216T013030-c807ed-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9961, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261216T013030-c807ed-T03` | explanation | {"feature": "duration", "value": 286.2, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261216T013030-c807ed-T03` | explanation | {"feature": "src_pkts", "value": 126, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261216T013030-c807ed-T03` | explanation | {"feature": "src_ip_bytes", "value": 82528, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T013030-c807ed-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261216T013030-c807ed-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.class_profile_dst_port | `INV-20261216T013030-c807ed-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E01.dst_pkts | `INV-20261216T013030-c807ed-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 99.61% confidence, supported by SHAP contributions from duration (286.2s), source packe" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 24067 prompt + 3709 completion tokens, 65.99 s total (0.411 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.