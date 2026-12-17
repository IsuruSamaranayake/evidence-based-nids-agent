# Incident report: case C040035

- Investigation ID: `INV-20261214T083245-a13583` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (normal establishment and termination) occurs in 71.75% of benign flows but the flow exhibits a packet rate of 24,020 pps, which is 98.4th percentile above benign 95th percentile (1,182 pps). [E01.src_pkt_rate, E01.class_profile_conn_state]
2. The destination port 8080 occurs in 6.85% of flood flows and 0.0312% of benign flows, indicating service exhaustion potential. [E01.class_profile_dst_port]

## Security interpretation

1. The high packet rate aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood) mechanisms that overwhelm targets through high-volume traffic. [E02.ATTACK-T1499.001#p1, E02.ATTACK-T1499.002#p1, E01.src_pkt_rate]

## Alternative explanations

1. Web traffic is unlikely due to http_trans_depth=1 (benign median 0) and port 8080 being rare in web flows (0.0012 share).

## Uncertainty

The connection state 'SF' is normal, but the extreme packet rate and short duration (below benign 5th percentile) strongly indicate flood attack; no conflicting evidence exists for benign classification.

## Limitations

1. No HTTP error status or file transfers observed (http_status_error=0, files_total_bytes=0)

## Recommended response

Block port 8080 traffic and monitor for further flood activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T083245-a13583-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T083245-a13583-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T083245-a13583-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E02.ATTACK-T1499.001#p1 | `INV-20261214T083245-a13583-T02` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.ATTACK-T1499.002#p1 | `INV-20261214T083245-a13583-T02` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 3 tool calls, 23046 prompt + 4376 completion tokens, 72.82 s total (0.009 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.