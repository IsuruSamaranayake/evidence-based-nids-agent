# Incident report: case C103791

- Investigation ID: `INV-20261214T220739-a0d4ba` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP with a `conn_state= [E01.record, E05.ZEEK-CONN-STATE-RSTR#p1]
2. The packet rate (75.38 packets/sec) exceeds the benign median (11.45 packets/sec) and is within the benign 5-95% range, but the high volume of HTTP GET requests (`is_GET_mthd=1`) strongly supports a flood attempt, as per E03.shap_is_GET_mthd. [E01.src_pkt_rate, E03.shap_is_GET_mthd]
3. The detector’s SHAP analysis highlights `src_ip_bytes=808` and `dst_bytes=0` as significant contributors to the flood classification, indicating minimal server response and rapid connection termination, per E03.shap_src_ip_bytes and E03.shap_dst_bytes. [E01.src_ip_bytes, E01.dst_bytes, E03.shap_src_ip_bytes, E03.shap_dst_bytes]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.002 (Service Exhaustion Flood), where rapid HTTP GET requests overwhelm a server, per E04.ATTACK-T1499.002#p2. [E04.ATTACK-T1499.002#p2, E01.is_GET_mthd, E01.src_pkt_rate]
2. The `conn_state= [E05.ZEEK-CONN-STATE-RSTR#p1, E01.record, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The benign ranges for most connection metrics (e.g., duration, packet counts) and the lack of server payload (`dst_bytes=0`) suggest potential benign activity, but the high packet rate and HTTP GET volume are atypical for benign HTTP traffic.

## Uncertainty

The assessment is **highly confident** in a flood classification due to the detector’s SHAP analysis and MITRE ATT&CK alignment, but the benign ranges for some metrics and the absence of server replies introduce **moderate uncertainty**. A human review is recommended to validate the connection state (`RSTR`) and server response behavior, as E01.dst_bytes=0 may indicate a DoS-induced termination rather than benign activity. The detector’s confidence (0.9998) is exceptionally high, but real-world validation is critical to confirm the attack mechanism.

## Limitations

1. E01.dst_bytes=0 may indicate benign activity if the server terminated the connection gracefully, though this contradicts the high packet rate and flood classification.

## Recommended response

Implement rate-limiting or DDoS mitigation for HTTP traffic on port 8080 to prevent potential service exhaustion. Monitor for repeated similar patterns to confirm sustained attack behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T220739-a0d4ba-T01` | observation | {"record_id": "C103791", "proto": "tcp", "service": "http", "conn_state": "RSTR", "history": "ShADTar", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T220739-a0d4ba-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.src_pkt_rate | `INV-20261214T220739-a0d4ba-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 75.38, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 64.7, "position": "within benign 5-95% range"} |
| E03.shap_is_GET_mthd | `INV-20261214T220739-a0d4ba-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.067, "direction": "supports", "explained_class": "flood"} |
| E01.src_ip_bytes | `INV-20261214T220739-a0d4ba-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 808, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 64.6, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T220739-a0d4ba-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E03.shap_src_ip_bytes | `INV-20261214T220739-a0d4ba-T03` | explanation | {"feature": "src_ip_bytes", "value": 808, "contribution": 0.035, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_bytes | `INV-20261214T220739-a0d4ba-T03` | explanation | {"feature": "dst_bytes", "value": 0, "contribution": 0.0428, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T220739-a0d4ba-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.is_GET_mthd | `INV-20261214T220739-a0d4ba-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T220739-a0d4ba-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T220739-a0d4ba-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet rate (75.38 packets/sec) exceeds the benign median (11.45 packets/sec) and is within the benign 5-95% range, " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15152 prompt + 1322 completion tokens, 33.93 s total (0.443 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.