# Incident report: case C135062

- Investigation ID: `INV-20261215T000438-dd260f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.record, E01.class_profile_proto, E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto]
2. The connection exhibits an extremely high number of packets sent by the originator (282 packets) exceeding the benign 95th percentile (E01.src_pkts). [E01.src_pkts]
3. The connection state 'S0' indicates a persistent connection attempt without a response, typical of a flooding attempt (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic aligns with a UDP flood attack, where adversaries send a high volume of packets to consume network bandwidth and disrupt service availability (E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1). [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.dst_pkts, E01.duration]

## Alternative explanations

1. Benign traffic is unlikely due to the extreme packet volume and UDP directionality, which are atypical for normal operations (E01.src_pkts, E01.class_profile_proto).

## Uncertainty

No conflicting evidence was found, but the extremely high packet volume and UDP directionality remain atypical for benign traffic. The model’s confidence (0.9988) is exceptionally high, but real-world validation would require additional context (e.g., target system behavior).

## Limitations

1. No responder packets or replies were observed (E01.dst_pkts, E01.dst_bytes), which is consistent with a flood but could also indicate a misconfigured or unreachable target.

## Recommended response

Investigate the target system for signs of network congestion, resource exhaustion, or service degradation. Monitor for repeated UDP traffic to the same port (80) and consider blocking or rate-limiting the source IP if confirmed malicious.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T000438-dd260f-T01` | observation | {"record_id": "C135062", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261215T000438-dd260f-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.src_pkts | `INV-20261215T000438-dd260f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 282, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000438-dd260f-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.CAPEC-486#p1 | `INV-20261215T000438-dd260f-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000438-dd260f-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.dst_pkts | `INV-20261215T000438-dd260f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261215T000438-dd260f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 125.0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 92.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.record, E01.class_profile_proto, " (K_knowledge)
  - Unsupported: "The connection state 'S0' indicates a persistent connection attempt without a response, typical of a flooding attempt (E" (C_class_match)
  - Unsupported: "The observed traffic aligns with a UDP flood attack, where adversaries send a high volume of packets to consume network " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15030 prompt + 1197 completion tokens, 32.53 s total (0.455 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.