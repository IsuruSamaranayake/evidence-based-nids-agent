# Incident report: case C090209

- Investigation ID: `INV-20261214T092316-f9ec8e` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP with a conn_state of SF, which is common in both benign and flood traffic flows, as indicated by E01.benign_share_conn_state and E01.class_profile_conn_state. [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The originator exhibits an abnormally high packet rate of 24,300 packets per second, which exceeds the benign 95th percentile (1182.0 packets/sec) as per E01.src_pkt_rate, suggesting potential network exhaustion behavior. [E01.src_pkt_rate]

## Security interpretation

1. The high packet rate aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood), where adversaries flood network resources to cause denial-of-service, supported by E04.ATTACK-T1499.001#p1 and E04.ATTACK-T1498.001#p1. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate]
2. Despite the high packet rate, the connection duration is extremely short (0.000358 seconds), which is below the benign 5th percentile (0.000422 seconds) as per E01.duration, reducing the likelihood of sustained flooding. [E04.ATTACK-T1499.002#p1, E01.duration]

## Alternative explanations

1. The connection could be a benign micro-service call with a brief, high-frequency exchange, given the benign percentile for most other metrics (e.g., E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes).
2. The undefined service (`-`) and port 8080, while common in benign and flood traffic, do not definitively classify the flow, as per E01.class_profile_service and E01.class_profile_dst_port.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the high packet rate strongly suggests a potential flood attempt, the short duration and benign percentile for most other metrics raise doubts about sustained malicious activity. Additional context or human review is required to resolve ambiguity.

## Limitations

1. The model’s SHAP explanations (e.g., E03.shap_http_trans_depth, E03.shap_service_-) do not definitively support or refute the classification due to opposing contributions.
2. The absence of HTTP methods (e.g., `GET`) reduces suspicion of web-related flooding, but the high packet rate remains a critical but ambiguous indicator.

## Recommended response

Further investigation is recommended to determine whether this is a benign micro-service interaction or a low-volume flood attempt. Consider monitoring for repeated or escalated traffic patterns or conducting a manual inspection of the connection context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T092316-f9ec8e-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261214T092316-f9ec8e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkt_rate | `INV-20261214T092316-f9ec8e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T092316-f9ec8e-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T092316-f9ec8e-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T092316-f9ec8e-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261214T092316-f9ec8e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Despite the high packet rate, the connection duration is extremely short (0.000358 seconds), which is below the benign 5" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 24435 prompt + 1309 completion tokens, 39.13 s total (1.23 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.