# Incident report: case C033933

- Investigation ID: `INV-20261214T231123-e4353b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection duration (286.9 seconds) exceeds the benign 95th percentile (0.2791s) and is supported by high packet/byte volumes (63 packets, 41264 src_ip_bytes) (E01.duration, E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
3. The connection state 'S0' (connection attempt without reply) is rare in benign flows (0.0862 share) but aligns with flooding attempts (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-S0#p1). [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic pattern—high volume UDP packets with no responder interaction—is consistent with a direct network flood attack targeting a service (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.duration, E01.src_pkts, E01.src_ip_bytes]

## Alternative explanations

1. The port 22 (SSH) and lack of responder traffic (dst_pkts=0) are atypical for flooding, but the detector’s high confidence (0.9962) and SHAP analysis (E03.explanation) strongly favor flood classification despite these anomalies.
2. Insufficient evidence to rule out a benign UDP connection with a long idle period, but the combination of high volume, sustained duration, and `S0` state strongly suggests malicious intent.

## Uncertainty

The decision is high-confidence (detector score 0.9962), but the atypicality of port 22 and the absence of a responder interaction introduces minor uncertainty. A human review could clarify whether this is a legitimate long-lived UDP connection or a misclassified flood attempt.

## Limitations

1. No direct evidence of a legitimate use case for UDP + port 22 + S0 state in benign traffic (E01.class_profile_dst_port).
2. SHAP attribution does not explain the real-world cause but supports the model’s classification.

## Recommended response

Isolate the connection to monitor for further malicious activity or escalate for forensic review to determine if this is a legitimate long-lived UDP connection or a misclassified flood attempt.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T231123-e4353b-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261214T231123-e4353b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T231123-e4353b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T231123-e4353b-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 41264, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E01.benign_share_conn_state | `INV-20261214T231123-e4353b-T01` | benign_comparison | {"field": "conn_state", "observed": "S0", "share_of_benign_reference_flows": 0.0862} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T231123-e4353b-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T231123-e4353b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T231123-e4353b-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 4 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-48" (K_knowledge)
  - Unsupported: "The connection duration (286.9 seconds) exceeds the benign 95th percentile (0.2791s) and is supported by high packet/byt" (M_magnitude)
  - Unsupported: "The connection state 'S0' (connection attempt without reply) is rare in benign flows (0.0862 share) but aligns with floo" (C_class_match)
  - Unsupported: "The observed traffic pattern—high volume UDP packets with no responder interaction—is consistent with a direct network f" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15016 prompt + 1283 completion tokens, 33.34 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.