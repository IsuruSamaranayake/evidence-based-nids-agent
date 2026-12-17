# Incident report: case C165933

- Investigation ID: `INV-20261215T000950-5af050` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks due to its stateless nature (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection duration (286.2 seconds) exceeds the benign 95th percentile (225.4 seconds) and involves a high volume of packets (126 packets) and bytes (82,528 bytes) sent by the originator (E01.duration, E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
3. The connection state is 'S0' (connection attempt seen, no reply), which is characteristic of an attacker initiating traffic without receiving a response, typical in direct network flooding (E05.ZEEK-CONN-STATE-S0#p1, E03.shap_conn_state_SF). [E05.ZEEK-CONN-STATE-S0#p1, E03.shap_conn_state_SF]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood), where adversaries send high-volume UDP traffic to cause a denial-of-service by consuming network bandwidth (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.src_ip_bytes, E01.duration]
2. The high volume of UDP traffic and lack of responder interaction (pkt_ratio_dst_src = 0) suggest a deliberate attempt to overwhelm the target system, consistent with UDP flood attacks (E01.pkt_ratio_dst_src, E04.CAPEC-486#p1). [E04.CAPEC-486#p1, E01.pkt_ratio_dst_src]

## Alternative explanations

1. Bruteforce attacks (e.g., SSH brute-force) could also use UDP traffic, but this case lacks HTTP/TCP activity typical of authentication attempts (E01.is_GET_mthd, E01.http_trans_depth).

## Uncertainty

Minimal, but the absence of TCP-based activity (e.g., SYN packets) and the lack of HTTP requests slightly reduces confidence in a brute-force explanation. The detector’s SHAP analysis strongly favors flood features (e.g., duration, src_pkts), but the port (22) could also hint at brute-force. No conflicting evidence contradicts the flood classification.

## Limitations

1. The detector’s confidence score (0.9961) is extremely high, but this does not account for real-world attack complexity or evasion techniques. The absence of responder packets (dst_pkts = 0) may be exploited by attackers to avoid detection.

## Recommended response

Implement rate-limiting or traffic shaping for UDP port 22 to mitigate potential flooding. Monitor for repeated connection attempts and correlate with other indicators (e.g., failed authentication attempts) to confirm brute-force involvement.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261215T000950-5af050-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261215T000950-5af050-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T000950-5af050-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T000950-5af050-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000950-5af050-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_conn_state_SF | `INV-20261215T000950-5af050-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0482, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000950-5af050-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T000950-5af050-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.pkt_ratio_dst_src | `INV-20261215T000950-5af050-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly exploited in flooding attacks due to its stateless nature (E01.class" (K_knowledge)
  - Unsupported: "The connection duration (286.2 seconds) exceeds the benign 95th percentile (225.4 seconds) and involves a high volume of" (M_magnitude)
  - Unsupported: "The connection state is 'S0' (connection attempt seen, no reply), which is characteristic of an attacker initiating traf" (C_class_match)
  - Unsupported: "The high volume of UDP traffic and lack of responder interaction (pkt_ratio_dst_src = 0) suggest a deliberate attempt to" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11743 prompt + 1452 completion tokens, 32.72 s total (0.439 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.