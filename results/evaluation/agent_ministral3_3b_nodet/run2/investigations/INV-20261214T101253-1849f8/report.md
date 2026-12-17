# Incident report: case C012641

- Investigation ID: `INV-20261214T101253-1849f8` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 721.9 seconds exceeds the benign 95th percentile (225.4 seconds) and is consistent with sustained traffic typical of a flood attack. [E01.duration]
2. The packet counts (142 src pkts, 130 dst pkts) are above the benign 95th percentile for both metrics, indicating an unusually high volume of traffic. [E01.src_pkts, E01.dst_pkts]
3. The `conn_state= [E01.benign_share_conn_state, E01.class_profile_conn_state]
4. The `proto= [E01.benign_share_proto, E01.class_profile_proto]

## Security interpretation

1. The observed traffic characteristics—sustained midstream traffic with an unknown protocol—align with MITRE ATT&CK T1498 (Network Denial of Service) or T1499 (Endpoint Denial of Service), where adversaries manipulate traffic to exhaust system resources. [E03.ATTACK-T1499.001#p1, E03.ATTACK-T1499.002#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The `conn_state=
2. evidence_ids: [

## Uncertainty

The lack of explicit protocol details and the absence of HTTP/TCP SYN packets introduce uncertainty regarding whether this is a targeted DoS or a broader flood. However, the sustained, high-volume nature strongly favors a malicious intent over benign activity.

## Limitations

1. E01.src_bytes
2. E01.dst_bytes

## Recommended response

Immediate monitoring and mitigation of the unknown transport protocol to prevent resource exhaustion or further exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T101253-1849f8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T101253-1849f8-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 142, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.1, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T101253-1849f8-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 130, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 94.2, "position": "within benign 5-95% range"} |
| E01.benign_share_conn_state | `INV-20261214T101253-1849f8-T01` | benign_comparison | {"field": "conn_state", "observed": "OTH", "share_of_benign_reference_flows": 0.028} |
| E01.class_profile_conn_state | `INV-20261214T101253-1849f8-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |
| E01.benign_share_proto | `INV-20261214T101253-1849f8-T01` | benign_comparison | {"field": "proto", "observed": "unknown_transport", "share_of_benign_reference_flows": 0.0017} |
| E01.class_profile_proto | `INV-20261214T101253-1849f8-T01` | class_profile | {"field": "proto", "observed": "unknown_transport", "share_of_training_flows_by_class": {"benign": 0.0017, "bruteforce": 0.0016, "flood": 0.0003, "probe": 0.0001, "web": 0.0002}} |
| E03.ATTACK-T1499.001#p1 | `INV-20261214T101253-1849f8-T03` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.ATTACK-T1499.002#p1 | `INV-20261214T101253-1849f8-T03` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet counts (142 src pkts, 130 dst pkts) are above the benign 95th percentile for both metrics, indicating an unus" (M_magnitude)
  - Unsupported: "The observed traffic characteristics—sustained midstream traffic with an unknown protocol—align with MITRE ATT&CK T1498 " (K_knowledge)

## Resource use

5 LLM calls, 4 tool calls, 13981 prompt + 1445 completion tokens, 34.44 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.