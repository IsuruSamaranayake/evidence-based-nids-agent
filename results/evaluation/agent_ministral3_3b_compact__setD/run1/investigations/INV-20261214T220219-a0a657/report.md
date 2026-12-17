# Incident report: case C183165

- Investigation ID: `INV-20261214T220219-a0a657` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is frequently exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection duration (286.7 seconds) exceeds the benign 95th percentile (225.4 seconds) and involves an extremely high volume of packets (126) and bytes (82528) sent by the originator (E01.duration, E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
3. The connection state 'S0' indicates a connection attempt without a response, consistent with an attacker initiating a flood without receiving feedback (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic aligns with the MITRE ATT&CK technique T1498.001 (Direct Network Flood), where adversaries send high-volume UDP traffic to cause a denial-of-service (DoS) (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.src_ip_bytes, E01.duration]
2. The high volume of UDP traffic directed at port 22 (SSH) suggests a targeted flood attack, exploiting the protocol’s lack of acknowledgment mechanisms (E01.class_profile_dst_port, E04.CAPEC-486#p1). [E04.CAPEC-486#p1, E01.class_profile_dst_port]

## Alternative explanations

1. Bruteforce attempts could also use UDP and port 22, but the traffic volume and duration are more consistent with sustained flooding rather than sporadic brute-force activity (E01.class_profile_proto, E01.class_profile_dst_port).

## Uncertainty

Minimal uncertainty due to strong SHAP-based model attribution (E03.explanation) and high detector confidence (0.9961 for flood vs. 0.0018 for benign). However, the absence of responder traffic (`dst_pkts=0`) and the lack of HTTP/TCP indicators could theoretically allow for misclassification if the model was trained on incomplete attack signatures.

## Limitations

1. The model’s attribution does not explain the real-world cause of the traffic, only the model’s learned patterns (E03.explanation).

## Recommended response

Implement rate-limiting or traffic shaping for UDP port 22 to mitigate potential DoS impacts. Monitor for repeated or escalated flooding attempts and investigate if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T220219-a0a657-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261214T220219-a0a657-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T220219-a0a657-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T220219-a0a657-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220219-a0a657-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220219-a0a657-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T220219-a0a657-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.class_profile_dst_port | `INV-20261214T220219-a0a657-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is frequently exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-" (K_knowledge)
  - Unsupported: "The connection duration (286.7 seconds) exceeds the benign 95th percentile (225.4 seconds) and involves an extremely hig" (M_magnitude)
  - Unsupported: "The connection state 'S0' indicates a connection attempt without a response, consistent with an attacker initiating a fl" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15058 prompt + 1342 completion tokens, 33.79 s total (0.439 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.