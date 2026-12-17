# Incident report: case C090209

- Investigation ID: `INV-20261214T152934-921aa3` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' indicates a fully established and terminated TCP connection, which is consistent with flood traffic that may not immediately terminate connections but continues at high volume. [E01.record, E01.benign_share_conn_state]
2. The packet rate of 24300.0 packets per second exceeds the 95th percentile of benign flows (11.45 pps), strongly suggesting abnormal, high-volume traffic indicative of a flood attack. [E01.src_pkt_rate, E01.benign_share_proto]
3. The destination port 8080, while rare in probe/attack flows (0.0046), is more commonly associated with benign and flood traffic (0.0312 and 0.0685, respectively), aligning with potential service exhaustion. [E01.class_profile_dst_port]
4. The duration of 0.000358 seconds is below the 5th percentile of benign flows (0.000422), indicating rapid, transient activity typical of a DoS flood rather than a sustained benign connection. [E01.duration]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood), where adversaries overwhelm network services with rapid, high-volume TCP traffic. [E03.ATTACK-T1499.001#p1, E03.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.duration, E01.class_profile_dst_port]
2. The absence of HTTP methods (e.g., `is_GET_mthd = 0`) and the high packet rate suggest the flood bypasses typical application-layer checks, consistent with a direct network-level DoS attack. [E03.ATTACK-T1498.001#p1, E01.http_trans_depth, E01.src_pkt_rate]

## Alternative explanations

1. The benign port usage (8080) and connection state 'SF' could theoretically suggest a benign flow, but the extreme packet rate and duration strongly contradict this, as benign flows rarely exhibit such metrics.
2. If the server actively terminated the connection (e.g., via REJ state), this would rule out a flood; however, the observed 'SF' state indicates a completed connection, which may not align with a pure flood attack that often terminates early.

## Uncertainty

Moderate uncertainty exists due to conflicting benign/flood port usage (8080) and the lack of explicit server rejection (REJ) or early termination (S1). The high packet rate is definitive, but the benign connection state 'SF' could imply a misclassified benign flow or a flood that completes connections without immediate termination. Further investigation of server-side responses or additional flows would improve confidence.

## Limitations

1. E01.http_status_error
2. E01.files_total_bytes

## Recommended response

Monitor for sustained high-volume traffic on port 8080 and investigate server-side logs for connection termination patterns. Consider implementing rate-limiting or traffic shaping to mitigate potential service exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T152934-921aa3-T01` | observation | {"record_id": "C090209", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadTtFf", "dst_port": 8080} |
| E01.benign_share_conn_state | `INV-20261214T152934-921aa3-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkt_rate | `INV-20261214T152934-921aa3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E01.benign_share_proto | `INV-20261214T152934-921aa3-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.class_profile_dst_port | `INV-20261214T152934-921aa3-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.duration | `INV-20261214T152934-921aa3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E03.ATTACK-T1499.001#p1 | `INV-20261214T152934-921aa3-T03` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.ATTACK-T1499.002#p1 | `INV-20261214T152934-921aa3-T03` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.ATTACK-T1498.001#p1 | `INV-20261214T152934-921aa3-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.http_trans_depth | `INV-20261214T152934-921aa3-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 10678 prompt + 1474 completion tokens, 32.91 s total (0.009 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.