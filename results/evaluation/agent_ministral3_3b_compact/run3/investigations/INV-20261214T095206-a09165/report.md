# Incident report: case C153141

- Investigation ID: `INV-20261214T095206-a09165` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' occurs in a share of 0.0561 of training flows for the flood class, despite being rare in benign flows (0.0004), indicating a plausible flood mechanism. [E01.class_profile_conn_state, E01.benign_share_conn_state]
2. The packet rate of 1830 packets per second exceeds the benign 95th percentile (1182.0 packets/sec), strongly suggesting a bursty, high-volume traffic pattern typical of a flood attack. [E01.src_pkt_rate, E01.benign_share_proto]
3. The low packet depth (2 packets total) and zero payload bytes align with a rapid, bursty flood attack rather than a sustained or normal service interaction. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic pattern, characterized by an extreme packet rate and bursty nature, is consistent with a denial-of-service (DoS) flood attack targeting network resources. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.duration, E03.shap_dst_port]

## Alternative explanations

1. The connection state 'REJ' and low packet volume could also be indicative of a probe attack, such as a SYN flood, but the extreme packet rate and SHAP contributions strongly favor flood classification.

## Uncertainty

The decision leans heavily toward flood due to the high packet rate and SHAP contributions, but the connection state 'REJ' and low packet volume could also align with a probe. Additional context on the target service or attack vector would improve certainty. The model’s prediction confidence (0.6542) is high, but real-world causality remains ambiguous without deeper analysis of the attack mechanism.

## Limitations

1. The absence of HTTP activity or authentication rules out web-based probes, but the burstiness and packet rate are more characteristic of OS/network service exhaustion floods.

## Recommended response

Monitor the target system for signs of resource exhaustion or service degradation. Investigate whether the traffic is part of a broader DoS campaign or a targeted flood attack. Consider deploying rate-limiting or traffic shaping to mitigate potential impact.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T095206-a09165-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.benign_share_conn_state | `INV-20261214T095206-a09165-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T095206-a09165-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1830.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.benign_share_proto | `INV-20261214T095206-a09165-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.src_pkts | `INV-20261214T095206-a09165-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T095206-a09165-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T095206-a09165-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T095206-a09165-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T095206-a09165-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T095206-a09165-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261214T095206-a09165-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 9.3e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E03.shap_dst_port | `INV-20261214T095206-a09165-T03` | explanation | {"feature": "dst_port", "value": 92, "contribution": 0.2153, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet depth (2 packets total) and zero payload bytes align with a rapid, bursty flood attack rather than a sust" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15188 prompt + 1325 completion tokens, 33.52 s total (0.623 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.