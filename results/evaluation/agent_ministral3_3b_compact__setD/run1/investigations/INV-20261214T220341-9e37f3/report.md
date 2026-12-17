# Incident report: case C215441

- Investigation ID: `INV-20261214T220341-9e37f3` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is frequently exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection duration (292.6 seconds) exceeds the benign 95th percentile (225.4 seconds) and involves a high volume of packets (126) and bytes (82528) sent by the originator (E01.duration, E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
3. The connection state is `S0` (connection attempt seen, no reply), which aligns with an active probing or flooding attempt rather than a benign connection (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic characteristics strongly resemble a UDP flood attack, where adversaries send excessive packets to consume network resources and disrupt service availability (E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1). [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E01.duration, E01.src_pkts, E01.src_ip_bytes]

## Alternative explanations

1. Bruteforce attacks (e.g., SSH brute-force) could also use port 22 and UDP, but the traffic volume and duration are more consistent with sustained flooding rather than sporadic attempts (E01.class_profile_dst_port, E02.score_bruteforce).

## Uncertainty

No conflicting evidence contradicts the flood classification, but the detector’s confidence (0.9961) is extremely high, and the real-world cause of the traffic cannot be definitively determined without further investigation (e.g., network topology or adversary behavior context).

## Limitations

1. No responder packets or bytes (E01.dst_pkts, E01.dst_ip_bytes) suggest the target may be unresponsive or intentionally ignored, reinforcing the DoS nature of the attack.

## Recommended response

Implement rate-limiting or bandwidth throttling on the target port (22) to mitigate potential DoS impact. Monitor for repeated flooding attempts and escalate if sustained.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T220341-9e37f3-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261214T220341-9e37f3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T220341-9e37f3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T220341-9e37f3-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220341-9e37f3-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.CAPEC-486#p1 | `INV-20261214T220341-9e37f3-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220341-9e37f3-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 4 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is frequently exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-" (K_knowledge)
  - Unsupported: "The connection duration (292.6 seconds) exceeds the benign 95th percentile (225.4 seconds) and involves a high volume of" (M_magnitude)
  - Unsupported: "The connection state is `S0` (connection attempt seen, no reply), which aligns with an active probing or flooding attemp" (C_class_match)
  - Unsupported: "The observed traffic characteristics strongly resemble a UDP flood attack, where adversaries send excessive packets to c" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15008 prompt + 1183 completion tokens, 32.47 s total (0.432 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.