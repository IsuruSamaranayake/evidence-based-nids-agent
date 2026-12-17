# Incident report: case C175975

- Investigation ID: `INV-20261216T012653-907123` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The flow C175975 shows UDP protocol with destination port 80 and connection state S0, which is consistent with flood attack patterns in MITRE ATT&CK T1498.001 and CAPEC-486. [E01.record, E01.class_profile_dst_port, E01.class_profile_proto, E01.class_profile_conn_state]
2. The detector predicts flood with 99.88% confidence (score: 0.9988), but the absence of responder packets (dst_pkts = 0) is not sufficient to confirm flood behavior without additional context. [E02.prediction, E01.dst_pkts]

## Security interpretation

1. The high-confidence prediction for flood (0.9988) aligns with MITRE ATT&CK T1498.001 and CAPEC-486, but the lack of responder packets and UDP port 80 (non-standard for HTTP) require further validation. [E03.CAPEC-486#p1, E03.ATTACK-T1498.001#p1, E02.prediction, E01.record]

## Alternative explanations

1. The destination port 80 may be misconfigured in O-RAN testbeds, or the flow could represent benign UDP traffic with no responder packets.

## Uncertainty

The detector's prediction is highly confident (0.9988), but the absence of responder packets and non-standard port 80 for UDP require additional evidence to confirm flood behavior. The tool failed to provide an explanation for the prediction (explain_prediction: not called), so the decision is insufficient_evidence.

## Limitations

1. The explain_prediction tool was not called, so the detector's reasoning cannot be validated.

## Recommended response

Investigate the flow's context (e.g., source IP, full packet capture) to determine if UDP port 80 is misconfigured or part of a legitimate service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T012653-907123-T01` | observation | {"record_id": "C175975", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_dst_port | `INV-20261216T012653-907123-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.class_profile_proto | `INV-20261216T012653-907123-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261216T012653-907123-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E02.prediction | `INV-20261216T012653-907123-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9988, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.dst_pkts | `INV-20261216T012653-907123-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E03.CAPEC-486#p1 | `INV-20261216T012653-907123-T03` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.ATTACK-T1498.001#p1 | `INV-20261216T012653-907123-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C175975 shows UDP protocol with destination port 80 and connection state S0, which is consistent with flood att" (K_knowledge)

## Resource use

8 LLM calls, 3 tool calls, 37754 prompt + 6226 completion tokens, 99.48 s total (0.035 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.