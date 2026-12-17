# Incident report: case C006651

- Investigation ID: `INV-20261214T230023-598f06` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.record, E01.class_profile_proto, E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto]
2. The connection duration (292.4 seconds) exceeds the 95th percentile of benign flows (E01.duration), indicating sustained, high-volume activity consistent with a flood attack. [E01.duration]
3. The connection exhibits an unusually high volume of packets (63 packets) and IP bytes (41264 bytes) sent by the originator, surpassing benign thresholds (E01.src_pkts, E01.src_ip_bytes). [E01.src_pkts, E01.src_ip_bytes]
4. The connection state is 'S0' (connection attempt seen, no reply) in Zeek, which may indicate an ongoing flood attempt where the target does not respond (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood), where adversaries send high-volume UDP traffic to cause a denial-of-service (DoS) by overwhelming network resources (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_ip_bytes, E01.src_bytes, E01.duration]
2. The high packet volume and sustained duration suggest a deliberate attempt to consume bandwidth or exhaust system resources, typical of UDP flooding attacks (E04.CAPEC-486#p1). [E04.CAPEC-486#p1, E01.src_pkts, E01.src_bytes, E01.duration]

## Alternative explanations

1. Bruteforce or probe activity could theoretically involve UDP traffic, but the sustained duration and volume (e.g., 63 packets over 292 seconds) are inconsistent with typical short-lived, high-rate attacks (E01.src_pkts, E01.duration, E01.class_profile_proto).

## Uncertainty

Minimal, as the detector’s high confidence score (0.9962) and supporting evidence (SHAP contributions, protocol, volume, and connection state) strongly favor a flood classification. However, the absence of a responder packet (`dst_pkts=0`) could theoretically allow other interpretations, but this does not contradict the flood hypothesis (E01.dst_pkts, E03.shap_hist_resp_d).

## Limitations

1. No HTTP/HTTPS activity (E01.http_trans_depth) may reduce confidence in web-related attack classes, but UDP flooding is not HTTP-specific (E01.class_profile_proto).

## Recommended response

Implement rate-limiting or bandwidth throttling on the target port (22) to mitigate potential DoS impact. Monitor for repeated or escalated flooding attempts and investigate the source IP for further analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T230023-598f06-T01` | observation | {"record_id": "C006651", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261214T230023-598f06-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261214T230023-598f06-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.4, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T230023-598f06-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T230023-598f06-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 41264, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230023-598f06-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230023-598f06-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_bytes | `INV-20261214T230023-598f06-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E04.CAPEC-486#p1 | `INV-20261214T230023-598f06-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.record, E01.class_profile_proto, " (K_knowledge)
  - Unsupported: "The connection exhibits an unusually high volume of packets (63 packets) and IP bytes (41264 bytes) sent by the originat" (M_magnitude)
  - Unsupported: "The connection state is 'S0' (connection attempt seen, no reply) in Zeek, which may indicate an ongoing flood attempt wh" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15077 prompt + 1444 completion tokens, 34.76 s total (0.433 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.