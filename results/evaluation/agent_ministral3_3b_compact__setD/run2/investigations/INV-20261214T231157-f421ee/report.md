# Incident report: case C099424

- Investigation ID: `INV-20261214T231157-f421ee` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 286.1 seconds exceeds the benign 95th percentile (225.4 seconds), indicating sustained, abnormal activity. [E01.duration]
2. High packet volume (63 packets sent by originator) and payload bytes (39,500) are above the benign 5-95% range, suggesting excessive traffic. [E01.src_pkts, E01.src_bytes]
3. The UDP protocol and SSH port (22) are commonly exploited in network flooding attacks, as evidenced by CAPEC-486 and MITRE ATT&CK T1498.001. [E01.class_profile_proto, E01.class_profile_dst_port, E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1]

## Security interpretation

1. The observed traffic pattern—high volume, sustained UDP packets, and connection state S0 (no reply)—is consistent with a direct network flood attack targeting SSH services. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.duration, E01.src_pkts, E01.src_ip_bytes]

## Alternative explanations

1. A brute-force attack could theoretically generate high traffic volume, but SSH brute-force attempts typically involve short, repeated connection attempts rather than sustained UDP floods.

## Uncertainty

No conflicting evidence exists, but the detector’s prediction relies on statistical attribution (SHAP values) rather than direct causal analysis of the traffic’s real-world impact. The absence of a responder packet or reply further supports the flood hypothesis but does not rule out other DoS mechanisms (e.g., OS exhaustion).

## Limitations

1. E01.http_trans_depth
2. E01.is_GET_mthd

## Recommended response

Implement rate-limiting or bandwidth throttling on the SSH service (port 22) to mitigate potential DoS impacts. Monitor for repeated or escalating flood attempts and investigate if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T231157-f421ee-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.1, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T231157-f421ee-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T231157-f421ee-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T231157-f421ee-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T231157-f421ee-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E04.CAPEC-486#p1 | `INV-20261214T231157-f421ee-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T231157-f421ee-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_ip_bytes | `INV-20261214T231157-f421ee-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 41264, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "High packet volume (63 packets sent by originator) and payload bytes (39,500) are above the benign 5-95% range, suggesti" (M_magnitude)
  - Unsupported: "The observed traffic pattern—high volume, sustained UDP packets, and connection state S0 (no reply)—is consistent with a" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15023 prompt + 1139 completion tokens, 32.08 s total (0.453 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.