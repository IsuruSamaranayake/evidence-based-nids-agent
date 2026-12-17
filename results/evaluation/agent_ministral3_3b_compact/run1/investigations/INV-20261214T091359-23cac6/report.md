# Incident report: case C213396

- Investigation ID: `INV-20261214T091359-23cac6` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration (0.2865 seconds) and packet exchange (1 packet each direction) fall within benign percentile ranges for UDP flows (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts]
2. The UDP protocol (E01.record) and half-open connection state 'SF' (E01.record, E06.ZEEK-CONN-STATE-SF#p1) are common in benign flows but also align with brief probing or port-scanning activities (E01.class_profile_proto, E01.class_profile_conn_state). [E01.record, E06.ZEEK-CONN-STATE-SF#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The flow’s single-packet exchange and low packet rate (3.478 packets/sec, E01.src_pkt_rate) are inconsistent with high-volume flooding attacks (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkt_rate]
2. The 'SF' connection state (E06.ZEEK-CONN-STATE-SF#p1) is more likely associated with probing or port-scanning activities (E05.CAPEC-308#p1, E05.CAPEC-308#p2) than sustained flooding. [E05.CAPEC-308#p1, E05.CAPEC-308#p2, E01.record, E01.src_pkt_rate]

## Alternative explanations

1. The benign prediction (0.6006) is supported by features like short duration and absence of HTTP errors (E02.score_benign, E03.shap_duration, E03.shap_http_status_error), but the unassigned service and 'SF' state (E01.service, E03.shap_service_-) conflict with strong benign attribution.
2. The detector’s SHAP analysis (E03.shap_service_-) shows a slight opposition to benign classification due to the unassigned service, but this is outweighed by other benign features (E03.shap_duration, E03.shap_hist_resp_d).

## Uncertainty

Conflicting evidence exists: while the flow’s brevity and benign percentile ranges support benignity, the 'SF' connection state and unassigned service align more closely with probing or port-scanning activities. The detector’s confidence (0.6006) is marginal, and no definitive attack mechanism (e.g., repeated packets, high volume) is observed. Further investigation is required to resolve ambiguity.

## Limitations

1. Lack of repeated packets or sustained traffic volume to confirm flooding (E01.src_pkts, E01.src_pkt_rate).
2. Unassigned service and 'SF' state lack strong correlation with attack patterns in the training data (E01.class_profile_service, E01.class_profile_conn_state).

## Recommended response

Monitor the flow for additional interactions or correlate with other network events. If no further activity is observed, classify as benign with caution. If repeated probing or unusual traffic patterns emerge, escalate for deeper investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T091359-23cac6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2865, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 50.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T091359-23cac6-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T091359-23cac6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T091359-23cac6-T01` | observation | {"record_id": "C213396", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E06.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T091359-23cac6-T06` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_proto | `INV-20261214T091359-23cac6-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261214T091359-23cac6-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T091359-23cac6-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T091359-23cac6-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_pkt_rate | `INV-20261214T091359-23cac6-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3.478, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 39.5, "position": "within benign 5-95% range"} |
| E05.CAPEC-308#p1 | `INV-20261214T091359-23cac6-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E05.CAPEC-308#p2 | `INV-20261214T091359-23cac6-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The UDP protocol (E01.record) and half-open connection state 'SF' (E01.record, E06.ZEEK-CONN-STATE-SF#p1) are common in " (C_class_match)

## Resource use

5 LLM calls, 6 tool calls, 15604 prompt + 1441 completion tokens, 35.27 s total (0.66 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.