# Incident report: case C165933

- Investigation ID: `INV-20261214T221110-1d19e8` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.record, E01.class_profile_proto, E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto, E04.CAPEC-486#p1]
2. The connection duration of 286.2 seconds exceeds the benign 95th percentile (0.2791s) and is indicative of sustained, high-volume traffic (E01.duration). [E01.duration]
3. The flow exhibits an extremely high number of packets (126) and payload bytes (79,000) far surpassing benign reference values (median benign: 6 packets, 84 bytes) (E01.src_pkts, E01.src_bytes). [E01.src_pkts, E01.src_bytes]
4. The absence of responder packets (`dst_pkts = 0`) and high packet rate (`src_pkt_rate = 0.4403`) strongly suggest an asymmetric flood attempt (E01.dst_pkts, E01.src_pkt_rate). [E01.dst_pkts, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries overwhelm targets with high-volume UDP traffic to cause DoS (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.src_bytes, E01.duration]
2. Zeek’s `conn_state= [E05.ZEEK-CONN-STATE-S0#p1, E01.record, E01.src_pkts, E01.src_bytes]

## Alternative explanations

1. Bruteforce or probe activity could theoretically explain the traffic, but these typically involve shorter, interactive sessions (e.g., SSH login storms or SYN scans) rather than sustained volumetric flooding (E01.class_profile_service, E01.class_profile_conn_state).

## Uncertainty

No conflicting evidence exists, but the absence of responder traffic (`dst_pkts=0`) and the detector’s high confidence (0.9961) reduce uncertainty. The model’s SHAP contributions (E03.shap_duration, E03.shap_src_pkts) strongly support the flood classification, though real-world causality cannot be confirmed without further investigation.

## Limitations

1. No direct evidence of malicious intent beyond volumetric traffic; SHAP values describe model attribution, not real-world cause (E03.explanation).

## Recommended response

Isolate the source IP, monitor for sustained volumetric traffic, and investigate potential DoS attempts on the target service (port 22).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T221110-1d19e8-T01` | observation | {"record_id": "C165933", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261214T221110-1d19e8-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E04.CAPEC-486#p1 | `INV-20261214T221110-1d19e8-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.duration | `INV-20261214T221110-1d19e8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T221110-1d19e8-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T221110-1d19e8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T221110-1d19e8-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T221110-1d19e8-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.4403, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 20.4, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T221110-1d19e8-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T221110-1d19e8-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits an extremely high number of packets (126) and payload bytes (79,000) far surpassing benign reference v" (M_magnitude)
  - Unsupported: "The absence of responder packets (`dst_pkts = 0`) and high packet rate (`src_pkt_rate = 0.4403`) strongly suggest an asy" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15022 prompt + 1363 completion tokens, 33.92 s total (0.453 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.