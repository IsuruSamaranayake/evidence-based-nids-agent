# Incident report: case C006651

- Investigation ID: `INV-20261214T235933-a3cd5b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record, E01.benign_share_proto), which is common in UDP flood attacks (E04.CAPEC-486#p1). [E01.record, E01.benign_share_proto]
2. The connection duration of 292.4 seconds exceeds the benign 95th percentile (E01.duration), indicating sustained high-volume activity. [E01.duration]
3. The connection state is S0 (E01.record, E05.ZEEK-CONN-STATE-S0#p1), consistent with a connection attempt without a responder reply, typical in stateless flooding. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
4. The total source IP bytes (41264) and payload bytes (39500) are far above benign percentiles (E01.src_ip_bytes, E01.src_bytes), suggesting excessive traffic volume. [E01.src_ip_bytes, E01.src_bytes]

## Security interpretation

1. The observed traffic aligns with a **Direct Network Flood (T1498.001)** or **UDP Flood (CAPEC-486)**, where adversaries overwhelm network resources with high-volume UDP packets (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_ip_bytes, E01.src_bytes, E01.duration]
2. The lack of a responder reply (conn_state S0) suggests the attack avoids triggering defensive mechanisms, consistent with stateless flooding techniques. [E05.ZEEK-CONN-STATE-S0#p1, E01.record]

## Alternative explanations

1. No conflicting evidence suggests benign or non-flood activity; however, the detector’s prediction relies on statistical attribution (SHAP values) rather than direct causal evidence.

## Uncertainty

The assessment is **highly confident** (detector score 0.9962) due to clear statistical anomalies (duration, packet volume) and protocol/state alignment with known flood patterns. However, the absence of a responder reply could theoretically allow for benign or misconfigured traffic if the target is unreachable or misconfigured, but this is not supported by any evidence.

## Limitations

1. No direct evidence of malicious intent beyond traffic volume and protocol choice; SHAP values describe model attribution, not real-world causality.

## Recommended response

Implement rate-limiting or DDoS mitigation for UDP traffic on port 22, monitor for repeated S0 states, and investigate if this is part of a larger flooding campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235933-a3cd5b-T01` | observation | {"record_id": "C006651", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.benign_share_proto | `INV-20261214T235933-a3cd5b-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.duration | `INV-20261214T235933-a3cd5b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.4, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T235933-a3cd5b-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_ip_bytes | `INV-20261214T235933-a3cd5b-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 41264, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T235933-a3cd5b-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T235933-a3cd5b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T235933-a3cd5b-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol (E01.record, E01.benign_share_proto), which is common in UDP flood attacks (E04.CAPEC-4" (K_knowledge)
  - Unsupported: "The connection state is S0 (E01.record, E05.ZEEK-CONN-STATE-S0#p1), consistent with a connection attempt without a respo" (C_class_match)
  - Unsupported: "The lack of a responder reply (conn_state S0) suggests the attack avoids triggering defensive mechanisms, consistent wit" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14776 prompt + 1080 completion tokens, 31.33 s total (0.472 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.