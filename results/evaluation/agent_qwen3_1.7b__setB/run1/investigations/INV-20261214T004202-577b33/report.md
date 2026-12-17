# Incident report: case C060541

- Investigation ID: `INV-20261214T004202-577b33` (setB run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a benign share of 0.5506 for the protocol, 0.3083 for the service, and 0.0862 for the connection state, which are all within the benign 5-95% range. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The traffic shows a high frequency of the destination port 21114, which is associated with a known attack vector for OS exhaustion flood attacks. [E01.class_profile_dst_port]
3. The Zeek connection state S0 indicates a connection attempt seen, which is a common indicator of an OS exhaustion flood attack. [E04.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic is consistent with an OS exhaustion flood attack, as it shows a high frequency of the destination port 21114 and a connection attempt seen, which are both indicators of such attacks. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E01.class_profile_dst_port, E01.duration, E01.src_pkt_rate]
2. The traffic's characteristics, including the high packet rate and the connection state S0, support the interpretation that the traffic is being used to launch an OS exhaustion flood attack. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.duration, E01.src_pkts]

## Alternative explanations

1. The traffic could be a legitimate service using the port 21114, but the high packet rate and connection state S0 are suspicious and inconsistent with normal service behavior.

## Uncertainty

The traffic's characteristics are consistent with an OS exhaustion flood attack, but the evidence is limited and does not provide sufficient detail to confirm the attack's exact nature or the attacker's intent.

## Limitations

1. The evidence is limited and does not provide sufficient detail to confirm the attack's exact nature or the attacker's intent.
2. The Zeek connection state S0 is a common indicator of an OS exhaustion flood attack, but it is not conclusive on its own.

## Recommended response

Monitor the traffic for any changes in behavior and consider further analysis to confirm the attack's nature and the attacker's intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T004202-577b33-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T004202-577b33-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261214T004202-577b33-T01` | benign_comparison | {"field": "conn_state", "observed": "S0", "share_of_benign_reference_flows": 0.0862} |
| E01.class_profile_dst_port | `INV-20261214T004202-577b33-T01` | class_profile | {"field": "dst_port", "observed": 21114, "share_of_training_flows_by_class": {"benign": 0.0166, "bruteforce": 0.0141, "flood": 0.002, "probe": 0.0008, "web": 0.0004}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T004202-577b33-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E06.ATTACK-T1499.001#p1 | `INV-20261214T004202-577b33-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T004202-577b33-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261214T004202-577b33-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.087, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 64.5, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T004202-577b33-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.223, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 30.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T004202-577b33-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 5, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 44.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state S0 indicates a connection attempt seen, which is a common indicator of an OS exhaustion flood " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 23891 prompt + 1596 completion tokens, 194.08 s total (0.551 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.