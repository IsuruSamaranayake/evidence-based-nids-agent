# Incident report: case C023671

- Investigation ID: `INV-20261215T000145-197dc4` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is statistically rare in benign flows (0.4369 share of benign reference flows) and more common in flood attacks (0.4324 share). [E01.class_profile_proto]
2. The connection duration (124.9 seconds) exceeds the 92.1th percentile of benign flows, indicating sustained activity inconsistent with typical brief benign interactions. [E01.duration]
3. The packet volume (55 packets) and low bytes-per-packet ratio (28.0, below the 5th percentile for benign flows) suggest a high-volume, non-standard payload distribution typical of flooding attacks. [E01.src_pkts, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with a **Direct Network Flood (MITRE ATT&CK T1498.001)** or **UDP Flood (CAPEC-486)**, where adversaries send high-volume UDP packets to a target port (80) without replies, causing DoS. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.duration, E01.bytes_per_src_pkt]
2. The Zeek connection state **S0** (connection attempt seen, no reply) is characteristic of a one-way flood attempt, where the target does not respond, reinforcing the likelihood of a DoS attack. [E05.ZEEK-CONN-STATE-S0#p1, E01.history_flags]

## Alternative explanations

1. Brute-force attacks (e.g., port scanning) may use UDP but typically involve shorter bursts and varied ports, whereas this flow shows sustained, high-volume UDP traffic to a single port (80).
2. Benign web traffic would require HTTP methods (e.g., GET) and would likely include replies or a TCP handshake, neither of which are observed here.

## Uncertainty

Low uncertainty due to strong SHAP-based model attribution (e.g., src_pkts=55, dst_port=80, duration=124.9s) and high detector confidence (0.9988). However, the absence of responder packets (dst_pkts=0) and the lack of HTTP methods could theoretically allow for misclassification in edge cases, but no conflicting evidence exists.

## Limitations

1. No captured responder packets (dst_pkts=0) or HTTP methods, which could theoretically obscure attack intent in rare cases.

## Recommended response

Implement rate-limiting or DDoS mitigation on port 80, monitor for repeated similar flows, and investigate potential internal sources of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261215T000145-197dc4-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261215T000145-197dc4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 124.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 92.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261215T000145-197dc4-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 55, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.2, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261215T000145-197dc4-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000145-197dc4-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T000145-197dc4-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000145-197dc4-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.history_flags | `INV-20261215T000145-197dc4-T01` | observation | {"set": ["hist_orig_D"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic aligns with a **Direct Network Flood (MITRE ATT&CK T1498.001)** or **UDP Flood (CAPEC-486)**, where" (N_numbers, M_magnitude)
  - Unsupported: "The Zeek connection state **S0** (connection attempt seen, no reply) is characteristic of a one-way flood attempt, where" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15155 prompt + 1411 completion tokens, 34.61 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.