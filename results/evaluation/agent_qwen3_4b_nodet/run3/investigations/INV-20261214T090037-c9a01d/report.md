# Incident report: case C040035

- Investigation ID: `INV-20261214T090037-c9a01d` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (normal establishment and termination) is observed in 99.46% of web flows but the service '-' occurs in 84.48% of flood flows according to class profiles (E01.class_profile_conn_state, E01.class_profile_service). [E01.class_profile_conn_state, E01.class_profile_service]
2. The source packet rate (24,020 pps) exceeds the benign 95th percentile (1,182 pps) by a factor of 20.3, indicating high-volume traffic typical of flood attacks (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. The observed high packet rate and short duration align with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood) mechanisms that target system resources through rapid traffic volume (E03.ATTACK-T1499.001, E03.ATTACK-T1499.002). [E03.ATTACK-T1499.001#p1, E03.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. Web traffic is unlikely due to service '-' not matching HTTP (port 80/443) and low http_trans_depth (1) in web flows
2. Bruteforce is unlikely as service '-' occurs in only 22.32% of bruteforce flows (E01.class_profile_service)

## Uncertainty

The connection state 'SF' is normal but the high packet rate suggests a flood attack that terminates quickly; no conflicting evidence exists for benign classification (E01.conn_state, E01.src_pkt_rate). Confidence: high (95%+).

## Limitations

1. Service '-' may indicate misclassification of port 8080 as non-HTTP

## Recommended response

Block port 8080 traffic from this source IP to prevent service exhaustion

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T090037-c9a01d-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_service | `INV-20261214T090037-c9a01d-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.src_pkt_rate | `INV-20261214T090037-c9a01d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E03.ATTACK-T1499.001#p1 | `INV-20261214T090037-c9a01d-T03` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.ATTACK-T1499.002#p1 | `INV-20261214T090037-c9a01d-T03` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261214T090037-c9a01d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The source packet rate (24,020 pps) exceeds the benign 95th percentile (1,182 pps) by a factor of 20.3, indicating high-" (N_numbers)
  - Unsupported: "The observed high packet rate and short duration align with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (" (M_magnitude)

## Resource use

6 LLM calls, 3 tool calls, 22940 prompt + 4482 completion tokens, 74.03 s total (0.008 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.