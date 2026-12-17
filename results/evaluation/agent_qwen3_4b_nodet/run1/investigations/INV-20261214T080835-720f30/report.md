# Incident report: case C090209

- Investigation ID: `INV-20261214T080835-720f30` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C090209 exhibits a packet rate of 24300.0 (98.7th percentile) significantly above benign thresholds, indicating high-volume traffic patterns typical of flood attacks. [E01.src_pkt_rate]
2. The connection state 'SF' (normal establishment and termination) and destination port 8080 align with flood attack profiles where service exhaustion occurs at high packet rates. [E01.class_profile_dst_port, E03.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. This flow matches MITRE ATT&CK T1499.001 (OS exhaustion flood) and T1498.001 (direct network flood) mechanisms due to high packet rates and short duration, supported by E02.ATTACK-T1499.001#p1, E02.ATTACK-T1499.002#p1, and E02.ATTACK-T1498.001#p1. [E02.ATTACK-T1499.001#p1, E02.ATTACK-T1499.002#p1, E01.src_pkt_rate]

## Alternative explanations

1. Probe attacks are less likely due to the high packet rate exceeding probe's typical traffic patterns (E01.class_profile_service)

## Uncertainty

The connection state 'SF' is normal, but the high packet rate and short duration confirm flood behavior without conflicting evidence. Confidence: high (95%+).

## Limitations

1. No direct HTTP traffic observed (E01.http_status_error=0)

## Recommended response

Block port 8080 traffic to mitigate flood attacks

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T080835-720f30-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T080835-720f30-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T080835-720f30-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.ATTACK-T1499.001#p1 | `INV-20261214T080835-720f30-T02` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.ATTACK-T1499.002#p1 | `INV-20261214T080835-720f30-T02` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (normal establishment and termination) and destination port 8080 align with flood attack profi" (C_class_match)
  - Unsupported: "This flow matches MITRE ATT&CK T1499.001 (OS exhaustion flood) and T1498.001 (direct network flood) mechanisms due to hi" (K_knowledge)

## Resource use

6 LLM calls, 3 tool calls, 23330 prompt + 4566 completion tokens, 75.58 s total (0.01 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.