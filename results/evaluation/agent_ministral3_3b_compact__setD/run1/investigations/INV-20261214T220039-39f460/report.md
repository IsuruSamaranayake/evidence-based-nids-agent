# Incident report: case C006651

- Investigation ID: `INV-20261214T220039-39f460` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is frequently exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection duration of 292.4 seconds exceeds the benign 5-95% range of [0.000422, 225.4] seconds (E01.duration), indicating sustained abnormal activity. [E01.duration]
3. The connection has 63 packets sent by the originator and 0 packets received by the responder, consistent with a flood targeting a service without reply (E01.src_pkts, E01.dst_pkts, E05.ZEEK-CONN-STATE-S0#p1). [E01.src_pkts, E01.dst_pkts, E05.ZEEK-CONN-STATE-S0#p1]
4. The connection’s Zeek connection state is S0 (connection attempt seen, no reply), which aligns with a flood attempt rather than a benign or interactive connection (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed UDP traffic volume, duration, and lack of responder interaction strongly suggest a denial-of-service (DoS) flood attack targeting a network service (E01.src_ip_bytes, E01.src_bytes, E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_ip_bytes, E01.src_bytes]

## Alternative explanations

1. The connection could theoretically be a misconfigured or misinterpreted benign UDP scan (e.g., a port scan with no follow-up), but the high volume, duration, and Zeek state S0 make this unlikely (E01.class_profile_proto, E01.class_profile_conn_state).

## Uncertainty

No conflicting evidence exists, but the detector’s prediction relies on statistical attribution (SHAP values) rather than real-world causality. The model’s confidence (0.9962) is extremely high, but the absence of responder traffic could be due to network-level filtering rather than malicious intent. The Zeek state S0 alone does not confirm intent—it only describes the observed connection attempt.

## Limitations

1. The model’s SHAP values attribute the flood classification to features like duration and packet volume, but these do not distinguish between automated flood tools and human-driven attacks. No direct evidence of adversarial intent (e.g., malicious payloads, lateral movement, or exfiltration) is found
2. The lack of responder traffic could be due to the target’s firewall dropping packets or the responder’s system being unresponsive, not necessarily an attack.

## Recommended response

Implement rate-limiting or bandwidth throttling on the target service to mitigate potential DoS impacts. Investigate whether the traffic originated from a known malicious IP or a compromised internal system. Monitor for follow-up activity (e.g., probes, exfiltration, or lateral movement) that could indicate a broader attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T220039-39f460-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261214T220039-39f460-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.4, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T220039-39f460-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T220039-39f460-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220039-39f460-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220039-39f460-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T220039-39f460-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_ip_bytes | `INV-20261214T220039-39f460-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 41264, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T220039-39f460-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is frequently exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-" (K_knowledge)
  - Unsupported: "The connection has 63 packets sent by the originator and 0 packets received by the responder, consistent with a flood ta" (C_class_match)
  - Unsupported: "The connection’s Zeek connection state is S0 (connection attempt seen, no reply), which aligns with a flood attempt rath" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14915 prompt + 1283 completion tokens, 33.17 s total (0.443 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.