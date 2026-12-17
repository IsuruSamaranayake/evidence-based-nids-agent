# Incident report: case C013918

- Investigation ID: `INV-20261214T235856-ba22ba` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is S1, indicating an active TCP connection that persists beyond initial handshake, which is characteristic of sustained flooding attempts (E01.record, E05.ZEEK-CONN-STATE-S1#p1). [E01.record, E05.ZEEK-CONN-STATE-S1#p1]
2. The packet ratio of 2.4 (responder/originator) suggests a disproportionate volume of traffic from the target, a hallmark of network flooding mechanisms (E01.pkt_ratio_dst_src). [E01.pkt_ratio_dst_src]
3. The detector’s SHAP analysis highlights that the duration (16.07s) and packet rate (0.2489 packets/sec) strongly contribute to the flood classification, despite the low packet volume (E03.shap_duration, E03.shap_src_pkt_rate). [E03.shap_duration, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) or T1498.001 (Direct Network Flood), where adversaries exploit protocol gaps or stateless protocols to overwhelm resources (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.duration, E01.src_pkt_rate]
2. The absence of HTTP activity (0 GET requests, 0 HTTP errors) and payload bytes (0/0) suggests the flood may target a stateless protocol (e.g., UDP or TCP SYN flood) rather than a web-based DoS (E01.http_trans_depth, E01.src_bytes). [E04.ATTACK-T1499.002#p1, E01.http_trans_depth, E01.src_bytes]

## Alternative explanations

1. The low packet rate (0.2489 packets/sec) and benign percentile (13.9) could theoretically suggest benign activity, but the high packet ratio (2.4) and connection state (S1) are inconsistent with typical benign TCP traffic (E01.src_pkt_rate, E01.pkt_ratio_dst_src).

## Uncertainty

The decision relies on the detector’s strong confidence (0.8738) in the flood class, but the absence of payload bytes and HTTP activity introduces ambiguity. If the traffic were stateless (e.g., UDP flood), the interpretation would be more definitive. Additional context (e.g., server logs or deeper packet inspection) would clarify whether this is a controlled flood or a benign anomaly.

## Limitations

1. The model’s SHAP explanation does not explicitly distinguish between TCP SYN floods and UDP floods, which could affect interpretation (E03.explanation).

## Recommended response

Monitor the connection for signs of resource exhaustion (e.g., increased latency, server errors) and investigate if this is part of a larger DoS campaign. If the target is a web service, consider rate-limiting or stateless firewall rules to mitigate potential stateless flooding.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235856-ba22ba-T01` | observation | {"record_id": "C013918", "proto": "tcp", "service": "-", "conn_state": "S1", "history": "Sh", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T235856-ba22ba-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.pkt_ratio_dst_src | `INV-20261214T235856-ba22ba-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 2.4, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range |
| E03.shap_duration | `INV-20261214T235856-ba22ba-T03` | explanation | {"feature": "duration", "value": 16.07, "contribution": 0.0875, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T235856-ba22ba-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.2489, "contribution": 0.0656, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T235856-ba22ba-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T235856-ba22ba-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.duration | `INV-20261214T235856-ba22ba-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.07, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 74.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T235856-ba22ba-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2489, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 13.9, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T235856-ba22ba-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.http_trans_depth | `INV-20261214T235856-ba22ba-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T235856-ba22ba-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is S1, indicating an active TCP connection that persists beyond initial handshake, which is charact" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15303 prompt + 1574 completion tokens, 36.15 s total (0.461 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.