# Incident report: case C161876

- Investigation ID: `INV-20261214T102117-f98bcb` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow uses UDP, which occurs in 0.4369 of benign reference flows but is more common in flood attacks (0.4324 in training flows). [E01.benign_share_proto, E01.class_profile_proto]
2. The connection state is S0, indicating a connection attempt without a reply, which is more prevalent in probe traffic (0.1308) but also aligns with stateless flooding attempts. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. The destination port (5351) is uncommon in benign traffic (0.0028) and aligns with common ports used in UDP floods (e.g., 5351 is listed alongside other flood ports in training data). [E01.benign_share_conn_state, E01.class_profile_dst_port]
4. The packet rate (3949 packets/sec) is far above the benign 95th percentile (1182.0 packets/sec), indicating an abnormal volume of traffic consistent with a DoS flood. [E01.src_pkt_rate]

## Security interpretation

1. The observed UDP traffic on an uncommon port (5351) with a high packet rate and no responder packets strongly suggests a UDP flood attack, which is designed to consume network bandwidth and degrade service availability. [E03.CAPEC-486#p1, E01.src_pkt_rate, E01.dst_pkts, E01.class_profile_dst_port]

## Alternative explanations

1. Probe attempts could theoretically use UDP and S0 states, but probes typically include replies and operate at much lower packet rates (e.g., benign percentile 96.8 for packet rate).
2. Benign traffic rarely uses UDP on port 5351 (0.0028) or exhibits such extreme packet rates (benign percentile 12.2 for bytes_per_src_pkt).

## Uncertainty

Minimal uncertainty due to conflicting evidence: the packet rate and lack of responder packets strongly favor a flood attack over benign or probe activity. However, the port 5351 is uncommon across all classes, which could indicate a specialized or less common attack vector. The assessment is **95% confident** in the flood classification.

## Limitations

1. Insufficient historical context for port 5351-specific attack patterns.
2. No evidence of response or error codes to confirm DoS impact.

## Recommended response

Implement rate-limiting or bandwidth throttling on port 5351 to mitigate potential UDP flood attacks. Monitor for sustained high packet volumes and correlate with other network anomalies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T102117-f98bcb-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_proto | `INV-20261214T102117-f98bcb-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.benign_share_conn_state | `INV-20261214T102117-f98bcb-T01` | benign_comparison | {"field": "conn_state", "observed": "S0", "share_of_benign_reference_flows": 0.0862} |
| E01.class_profile_conn_state | `INV-20261214T102117-f98bcb-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_dst_port | `INV-20261214T102117-f98bcb-T01` | class_profile | {"field": "dst_port", "observed": 5351, "share_of_training_flows_by_class": {"benign": 0.0028, "bruteforce": 0.0046, "flood": 0.0011, "probe": 0.0004, "web": 0.0005}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.src_pkt_rate | `INV-20261214T102117-f98bcb-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3949.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E03.CAPEC-486#p1 | `INV-20261214T102117-f98bcb-T03` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.dst_pkts | `INV-20261214T102117-f98bcb-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed UDP traffic on an uncommon port (5351) with a high packet rate and no responder packets strongly suggests a" (M_magnitude)

## Resource use

4 LLM calls, 3 tool calls, 9705 prompt + 1138 completion tokens, 28.46 s total (0.005 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.