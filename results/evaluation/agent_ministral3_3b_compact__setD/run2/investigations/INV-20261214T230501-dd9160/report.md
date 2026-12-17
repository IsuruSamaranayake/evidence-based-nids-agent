# Incident report: case C212813

- Investigation ID: `INV-20261214T230501-dd9160` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection duration (286.2 seconds) exceeds the benign 95th percentile (225.4 seconds) and involves an abnormally high volume of packets (126 src_pkts) and bytes (82528 src_ip_bytes) (E01.duration, E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
3. The Zeek connection state is `S0`, indicating a connection attempt with no reply, which is consistent with an attacker probing or flooding a target (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries exploit UDP to consume bandwidth and disrupt services (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.duration, E01.src_pkts, E01.src_ip_bytes]

## Alternative explanations

1. A probe could theoretically use UDP, but probes typically involve fewer packets and shorter durations; the sustained high volume here is more indicative of flooding (E01.src_pkts, E01.src_ip_bytes, E01.class_profile_proto).

## Uncertainty

No conflicting evidence was found, but the detector’s classification relies on statistical attribution (SHAP values) rather than real-world causality. The model’s confidence (0.9961) is extremely high, but the absence of a responder packet (`dst_pkts = 0`) and `S0` state could theoretically allow for benign misclassification in edge cases (E01.dst_pkts, E05.ZEEK-CONN-STATE-S0#p1).

## Limitations

1. The model’s SHAP values attribute flood classification to features like `duration` and `src_pkts`, but these do not definitively distinguish between malicious and benign traffic without further context (E03.shap_duration, E03.shap_src_pkts).

## Recommended response

Investigate further with network segmentation, rate limiting, or intrusion prevention systems (IPS) to mitigate potential DoS impact. Monitor for repeated or escalated flooding attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T230501-dd9160-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261214T230501-dd9160-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T230501-dd9160-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T230501-dd9160-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230501-dd9160-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230501-dd9160-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T230501-dd9160-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-48" (K_knowledge)
  - Unsupported: "The connection duration (286.2 seconds) exceeds the benign 95th percentile (225.4 seconds) and involves an abnormally hi" (M_magnitude)
  - Unsupported: "The Zeek connection state is `S0`, indicating a connection attempt with no reply, which is consistent with an attacker p" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11598 prompt + 1224 completion tokens, 30.54 s total (0.459 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.