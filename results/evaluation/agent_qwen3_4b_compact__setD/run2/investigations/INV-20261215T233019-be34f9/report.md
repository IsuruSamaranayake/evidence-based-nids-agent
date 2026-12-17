# Incident report: case C165933

- Investigation ID: `INV-20261215T233019-be34f9` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits UDP protocol with connection state S0 (no reply) and duration 286.2 seconds, exceeding benign 95th percentile thresholds for src_bytes and src_ip_bytes (79,000 and 82,528 respectively). [E01.record, E01.duration, E01.src_bytes, E01.src_ip_bytes]
2. SHAP analysis confirms duration, src_pkts, and src_ip_bytes contribute significantly to flood classification (0.0753, 0.0724, and 0.057 respectively). [E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where high-volume UDP traffic without replies overwhelms network resources. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record, E03.shap_dst_port]

## Alternative explanations

1. Benign flows show minimal duration (median 0.2791s), low packet counts (median 6), and negligible byte volumes (median 84), inconsistent with observed metrics.

## Uncertainty

No conflicting evidence exists; all metrics align with flood attack characteristics. Confidence is high (99.61% model score).

## Limitations

1. No direct evidence of malicious intent beyond traffic patterns

## Recommended response

Block UDP traffic to port 22 and monitor for sustained high-volume connections.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T233019-be34f9-T01` | observation | {"record_id": "C165933", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.duration | `INV-20261215T233019-be34f9-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261215T233019-be34f9-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261215T233019-be34f9-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E03.shap_duration | `INV-20261215T233019-be34f9-T03` | explanation | {"feature": "duration", "value": 286.2, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T233019-be34f9-T03` | explanation | {"feature": "src_pkts", "value": 126, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261215T233019-be34f9-T03` | explanation | {"feature": "src_ip_bytes", "value": 82528, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T233019-be34f9-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T233019-be34f9-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.shap_dst_port | `INV-20261215T233019-be34f9-T03` | explanation | {"feature": "dst_port", "value": 22, "contribution": 0.0536, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19283 prompt + 3680 completion tokens, 79.18 s total (0.412 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.