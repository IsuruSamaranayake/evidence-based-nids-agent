# Incident report: case C113348

- Investigation ID: `INV-20261215T210651-8a26a8` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic is UDP with connection state S0 (no reply) as observed in E01.record and E05.ZEEK-CONN-STATE-S0#p1 [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
2. The connection duration (292.6s) exceeds the 95th percentile of benign flows (225.4s) as documented in E01.duration [E01.duration]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where high-volume UDP traffic overwhelms resources without expected replies [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record, E01.duration, E01.src_bytes]

## Alternative explanations

1. The port 22 (SSH) is unusual for flood attacks but the model attributes it to flood behavior via SHAP contributions (E03.shap_dst_port)

## Uncertainty

The port 22 usage is atypical for flood attacks but the model's SHAP analysis confirms it contributes to flood classification (E03.shap_dst_port). Confidence is high based on strong feature alignment with flood patterns (E01.duration, E01.src_bytes).

## Limitations

1. The connection state S0 indicates no reply but does not confirm the attack's origin or intent

## Recommended response

Block UDP traffic to port 22 and monitor for sustained high-volume connections

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T210651-8a26a8-T01` | observation | {"record_id": "C113348", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T210651-8a26a8-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261215T210651-8a26a8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T210651-8a26a8-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T210651-8a26a8-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_bytes | `INV-20261215T210651-8a26a8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 81000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.9, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20055 prompt + 4052 completion tokens, 84.62 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.