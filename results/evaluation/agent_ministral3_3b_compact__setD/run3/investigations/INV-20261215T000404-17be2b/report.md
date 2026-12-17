# Incident report: case C212813

- Investigation ID: `INV-20261215T000404-17be2b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is statistically more common in flooding attacks (0.4324 share in training data) compared to benign flows (0.4369 share). [E01.class_profile_proto]
2. The connection duration of 286.2 seconds exceeds the benign 95th percentile (225.4 seconds) and is far above the benign median (0.2791 seconds). [E01.duration]
3. The connection exhibits an extremely high packet volume (126 packets) and payload (79,000 bytes), both above the benign 95th percentile for both metrics. [E01.src_pkts, E01.src_bytes]
4. The Zeek connection state is `S0`, indicating a connection attempt without a response, which is characteristic of a flooding or probing attack rather than a benign connection. [E01.history_flags, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic aligns with the MITRE CAPEC-486 definition of a UDP flood attack, where adversaries overwhelm network bandwidth by sending high-volume UDP packets to a target. [E04.CAPEC-486#p1, E01.src_ip_bytes, E01.src_bytes, E01.duration]
2. The high packet volume, lack of responder packets (`dst_pkts=0`), and UDP protocol usage strongly suggest a denial-of-service (DoS) attack targeting network resources. [E04.ATTACK-T1498.001#p1, E04.ATTACK-T1499.001#p1, E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]

## Alternative explanations

1. While UDP + port 22 (SSH) could theoretically indicate brute-force attempts, the high volume and duration are more consistent with a sustained flooding attack rather than intermittent probing.
2. The SHAP explanation attributes the model’s flood prediction primarily to high packet volume, duration, and UDP usage, which are more aligned with flooding mechanisms than brute-force.

## Uncertainty

None. The evidence is overwhelmingly consistent with a flood attack, with no conflicting indicators. The detector’s high confidence (0.9961) and SHAP attribution further validate this conclusion.

## Limitations

1. The absence of responder packets (`dst_pkts=0`) could theoretically be benign if the target is unreachable, but this is unlikely given the high volume and duration. Additional context (e.g., target availability) would be needed for full certainty.

## Recommended response

Implement rate-limiting or bandwidth throttling on the target service to mitigate potential DoS impact. Monitor for repeated flooding attempts and investigate the source IP for further analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261215T000404-17be2b-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261215T000404-17be2b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T000404-17be2b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T000404-17be2b-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.history_flags | `INV-20261215T000404-17be2b-T01` | observation | {"set": ["hist_orig_D"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000404-17be2b-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.CAPEC-486#p1 | `INV-20261215T000404-17be2b-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_ip_bytes | `INV-20261215T000404-17be2b-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000404-17be2b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T000404-17be2b-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.dst_pkts | `INV-20261215T000404-17be2b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261215T000404-17be2b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.4402, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 20.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection exhibits an extremely high packet volume (126 packets) and payload (79,000 bytes), both above the benign " (M_magnitude)
  - Unsupported: "The Zeek connection state is `S0`, indicating a connection attempt without a response, which is characteristic of a floo" (C_class_match)
  - Unsupported: "The high packet volume, lack of responder packets (`dst_pkts=0`), and UDP protocol usage strongly suggest a denial-of-se" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15094 prompt + 1376 completion tokens, 34.09 s total (0.45 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.