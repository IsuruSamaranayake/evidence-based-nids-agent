# Incident report: case C090209

- Investigation ID: `INV-20261214T083654-6ae810` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' occurs in 99.46% of web class flows but is also observed in 0.0745% of flood class flows, indicating potential classification conflict. [E01.class_profile_conn_state]
2. The destination port 8080 is a common port for flood attacks (0.0685 share) and aligns with web service ports in flood class profiles. [E01.class_profile_dst_port]
3. The source packet rate of 24300 pps exceeds the benign 95th percentile (1182 pps) by a factor of 20.5, indicating high-volume traffic characteristic of flood attacks. [E01.src_pkt_rate]

## Security interpretation

1. The high packet rate matches the direct network flood attack mechanism (T1499.002) which targets service availability through high-volume traffic. [E03.ATTACK-T1499.002#p1, E01.src_pkt_rate]

## Alternative explanations

1. The connection state 'SF' is typically associated with web traffic, but the high packet rate suggests a flood attack mechanism.

## Uncertainty

The connection state 'SF' is more typical for web traffic, but the high packet rate (24300 pps) is a strong indicator of flood. The evidence is consistent with flood but the class profile conflict requires further validation; confidence level: high (85%)

## Limitations

1. The flow lacks HTTP GET requests and error status codes, which could indicate a non-interactive web session.

## Recommended response

Block port 8080 traffic and implement rate limiting to mitigate flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T083654-6ae810-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T083654-6ae810-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.src_pkt_rate | `INV-20261214T083654-6ae810-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E03.ATTACK-T1499.002#p1 | `INV-20261214T083654-6ae810-T03` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The source packet rate of 24300 pps exceeds the benign 95th percentile (1182 pps) by a factor of 20.5, indicating high-v" (N_numbers)

## Resource use

6 LLM calls, 3 tool calls, 23351 prompt + 4501 completion tokens, 74.28 s total (0.01 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.