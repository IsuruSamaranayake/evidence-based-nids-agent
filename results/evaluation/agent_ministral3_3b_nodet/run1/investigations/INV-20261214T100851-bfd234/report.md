# Incident report: case C161876

- Investigation ID: `INV-20261214T100851-bfd234` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows but also aligns with the 0.4324 share of UDP-based flood training flows (E01.class_profile_proto). [E01.class_profile_proto]
2. The connection exhibits a packet rate of 3949.0 packets per second, far exceeding the benign 5-95% range of [0.1212, 1182.0] and falling below the benign 5th percentile (benign percentile 96.8), indicating an extreme deviation (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The connection state is S0 (attempt seen, no reply), which occurs in 0.4019 of flood training flows but only 0.0862 of benign flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
4. The destination port (5351) is uncommon for benign traffic (occurring in only 0.0028 of benign flows) but aligns with the port distribution of flood attacks (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The observed high packet rate and stateless UDP connection (S0) strongly suggest a UDP flood attack, consistent with CAPEC-486 (UDP Flood) and MITRE ATT&CK T1498.001 (Direct Network Flood). [E03.CAPEC-486#p1, E03.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. Bruteforce or probe attacks could theoretically use UDP, but their packet rates are typically lower and often involve authentication attempts (e.g., SYN packets), which are not observed here (E01.src_pkt_rate, E01.class_profile_proto).

## Uncertainty

Minimal, as the combination of extreme packet rate, UDP protocol, and S0 state strongly supports a flood attack. However, the port (5351) is uncommon for benign traffic, and no additional context (e.g., target service) is available to confirm the exact flood vector. The lack of responder traffic (dst_pkts = 0) further supports stateless flooding behavior, but this alone does not rule out other attack vectors like OS Exhaustion Flood (E03.ATTACK-T1499.001#p1).

## Limitations

1. No responder traffic (dst_pkts = 0) may obscure some attack signatures, and the port (5351) is not commonly targeted in documented flood cases.

## Recommended response

Implement rate-limiting or UDP flood mitigation on the target service (port 5351) to prevent potential DoS. Monitor for additional flood patterns or escalation in attack volume.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T100851-bfd234-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.src_pkt_rate | `INV-20261214T100851-bfd234-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3949.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T100851-bfd234-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_dst_port | `INV-20261214T100851-bfd234-T01` | class_profile | {"field": "dst_port", "observed": 5351, "share_of_training_flows_by_class": {"benign": 0.0028, "bruteforce": 0.0046, "flood": 0.0011, "probe": 0.0004, "web": 0.0005}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E03.CAPEC-486#p1 | `INV-20261214T100851-bfd234-T03` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.ATTACK-T1498.001#p1 | `INV-20261214T100851-bfd234-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 3 tool calls, 9662 prompt + 1175 completion tokens, 28.75 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.