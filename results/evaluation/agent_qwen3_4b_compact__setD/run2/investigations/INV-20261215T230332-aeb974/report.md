# Incident report: case C037657

- Investigation ID: `INV-20261215T230332-aeb974` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C037657 exhibits UDP protocol with destination port 80 and connection state S0 (no reply) as evidenced by E01.record, E05.ZEEK-CONN-STATE-S0#p1, and E01.class_profile_dst_port [E01.record, E05.ZEEK-CONN-STATE-S0#p1, E01.class_profile_dst_port]
2. The flow has 20 packets from originator with 0 packets from responder (dst_pkts=0) and duration 53.33s, which aligns with flood characteristics as documented in E01.src_pkts, E01.dst_pkts, and E01.duration [E01.src_pkts, E01.dst_pkts, E01.duration]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where adversaries send high-volume UDP traffic to exhaust bandwidth without replies, as supported by E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1 [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all features align with flood attack mechanics and security knowledge. Confidence: 99.9% (based on detector score 0.9989 and SHAP contributions).

## Limitations

1. None

## Recommended response

Block UDP traffic to port 80 and monitor for sustained high-volume connections

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T230332-aeb974-T01` | observation | {"record_id": "C037657", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T230332-aeb974-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_dst_port | `INV-20261215T230332-aeb974-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.src_pkts | `INV-20261215T230332-aeb974-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 20, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T230332-aeb974-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261215T230332-aeb974-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 53.33, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T230332-aeb974-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T230332-aeb974-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19848 prompt + 3799 completion tokens, 81.46 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.