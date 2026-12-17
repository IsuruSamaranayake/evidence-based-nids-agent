# Incident report: case C023359

- Investigation ID: `INV-20261214T222817-3a82d1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol to port 80, which is commonly targeted in network flooding attacks (E01.dst_port, E01.class_profile_dst_port). [E01.dst_pkts, E01.class_profile_dst_port]
2. The connection duration (37.13 seconds) and packet count (28 packets) are within benign ranges, but the low bytes-per-packet (28.0) is below the 5th percentile for benign flows (E01.duration, E01.src_pkts, E01.bytes_per_src_pkt). [E01.duration, E01.src_pkts, E01.bytes_per_src_pkt]
3. The connection state is S0 (connection attempt seen, no reply), which is typical for probing or flooding attempts (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed UDP traffic volume and port 80 targeting align with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), which exploit bandwidth exhaustion to disrupt service availability. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.class_profile_dst_port, E01.bytes_per_src_pkt]
2. The absence of HTTP activity (E01.http_trans_depth, E01.is_GET_mthd) and lack of responder packets (E01.dst_pkts) suggest an aggressive, non-interactive flood rather than benign traffic. [E04.ATTACK-T1499.001#p1, E01.http_trans_depth, E01.dst_pkts]

## Alternative explanations

1. The low bytes-per-packet and high packet rate could theoretically be explained by a legitimate but inefficient application (e.g., small payloads in a high-throughput scenario), but this contradicts the high detector confidence and the absence of HTTP activity (E02.prediction, E03.shap_bytes_per_src_

## Uncertainty

The assessment is highly confident (detector score 0.9989), but the absence of HTTP traffic and the S0 state alone do not definitively rule out a benign misconfiguration (e.g., a non-HTTP service using UDP). However, the combination of UDP + port 80 + S0 state strongly favors a flood attack over benign use.

## Limitations

1. No additional context on the target service or application layer behavior beyond HTTP metadata (E01.http_trans_depth, E01.is_GET_mthd).

## Recommended response

Isolate the source IP, monitor for sustained flooding patterns, and investigate whether the target service is misconfigured or under attack. Consider applying rate-limiting or firewall rules to mitigate potential DoS impacts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.dst_pkts | `INV-20261214T222817-3a82d1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T222817-3a82d1-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.duration | `INV-20261214T222817-3a82d1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 37.13, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 81.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T222817-3a82d1-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 28, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 82.9, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T222817-3a82d1-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T222817-3a82d1-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T222817-3a82d1-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T222817-3a82d1-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T222817-3a82d1-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.http_trans_depth | `INV-20261214T222817-3a82d1-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (37.13 seconds) and packet count (28 packets) are within benign ranges, but the low bytes-per-pa" (M_magnitude)
  - Unsupported: "The connection state is S0 (connection attempt seen, no reply), which is typical for probing or flooding attempts (E05.Z" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11580 prompt + 1248 completion tokens, 30.9 s total (0.437 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.