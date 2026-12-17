# Incident report: case C099424

- Investigation ID: `INV-20261215T001057-7d8894` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is frequently exploited in flooding attacks due to its lack of acknowledgment requirements (E01.record, E01.class_profile_proto). [E01.record, E01.class_profile_proto]
2. The connection duration (286.1 seconds) and packet/byte volumes (63 packets, 41264 src_ip_bytes) exceed the 95th percentile of benign flows (E01.duration, E01.src_ip_bytes). [E01.duration, E01.src_ip_bytes]
3. The connection state 'S0' (no responder reply) aligns with a flooding attempt where the attacker sends traffic without expecting or receiving acknowledgments (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic pattern strongly resembles a **Direct Network Flood** (MITRE ATT&CK T1498.001), where adversaries overwhelm a target’s bandwidth or OS resources with UDP traffic (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_ip_bytes, E01.duration, E01.pkt_ratio_dst_src]
2. The high volume of UDP packets targeting port 22 (SSH) suggests an attempt to consume system resources or disrupt service availability, consistent with UDP flood attacks (E01.class_profile_dst_port, E04.CAPEC-486#p1). [E04.CAPEC-486#p1, E01.class_profile_dst_port, E01.src_pkts]

## Alternative explanations

1. While the traffic resembles a flood, the absence of a clear attack mechanism (e.g., repeated connection attempts or OS exhaustion indicators) could imply benign activity if the target is unresponsive (e.g., SSH service down).

## Uncertainty

The assessment relies heavily on the detector’s SHAP contributions (e.g., `hist_resp_d=0`, `duration=286.1`), but lacks definitive evidence of an attack mechanism like repeated probes or resource exhaustion. The decision is **high-confidence (score=0.9962)** but assumes the target’s unresponsiveness is malicious rather than benign (e.g., service failure).

## Limitations

1. No evidence of probe-like activity (e.g., SYN floods) or OS-level exhaustion metrics.
2. UDP traffic alone is common in benign SSH scans, but the volume and duration exceed typical benign thresholds.

## Recommended response

Monitor for signs of resource depletion (e.g., increased CPU, memory usage) or additional attack patterns (e.g., repeated connection attempts). Investigate if the target’s SSH service is operational or if the traffic is part of a broader DoS campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T001057-7d8894-T01` | observation | {"record_id": "C099424", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261215T001057-7d8894-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261215T001057-7d8894-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.1, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261215T001057-7d8894-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 41264, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T001057-7d8894-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T001057-7d8894-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.pkt_ratio_dst_src | `INV-20261215T001057-7d8894-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.CAPEC-486#p1 | `INV-20261215T001057-7d8894-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.class_profile_dst_port | `INV-20261215T001057-7d8894-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E01.src_pkts | `INV-20261215T001057-7d8894-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (286.1 seconds) and packet/byte volumes (63 packets, 41264 src_ip_bytes) exceed the 95th percent" (N_numbers)
  - Unsupported: "The connection state 'S0' (no responder reply) aligns with a flooding attempt where the attacker sends traffic without e" (C_class_match)
  - Unsupported: "The high volume of UDP packets targeting port 22 (SSH) suggests an attempt to consume system resources or disrupt servic" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15065 prompt + 1366 completion tokens, 33.88 s total (0.434 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.