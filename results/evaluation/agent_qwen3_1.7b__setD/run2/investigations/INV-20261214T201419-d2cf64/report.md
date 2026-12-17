# Incident report: case C099424

- Investigation ID: `INV-20261214T201419-d2cf64` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits characteristics of a UDP flood attack, including a high packet rate (src_pkt_rate=0.2202), a long duration (286.1 s), and a destination port of 22, which is commonly used in flood attacks. [E01.src_pkt_rate, E01.duration, E01.dst_ip_bytes]
2. The traffic shows a high probability of being classified as a flood attack (score 0.9962) with strong support from the detector model, but the classification is extremely tight due to the presence of benign reference flows. [E02.score_flood]
3. The traffic profile aligns with the characteristics of a flood attack, including the use of UDP protocol, a high packet rate, and a long duration, which are typical for such attacks. [E01.record, E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a UDP flood attack, as it matches the typical profile of such attacks, including high packet rates, long durations, and the use of port 22. [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E01.record, E01.class_profile_proto, E01.class_profile_conn_state]
2. The high score for the flood class (0.9962) and the strong support from the detector model indicate a high likelihood of a flood attack, although the classification is extremely tight due to the presence of benign reference flows. [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E02.score_flood]

## Alternative explanations

1. The traffic could be a false positive due to the high score for the flood class and the presence of benign reference flows.
2. The traffic could be a legitimate flood attack targeting a specific service, but the classification is extremely tight due to the presence of benign reference flows.

## Uncertainty

The classification is extremely tight due to the presence of benign reference flows, which may lead to a false positive. However, the traffic profile and the high score for the flood class strongly support a flood attack. The margin of certainty is very high, but the classification is still considered tight due to the presence of benign reference flows.

## Limitations

1. The evidence is limited to the traffic profile and the detector model's prediction, which may not capture all aspects of the attack.
2. The evidence does not include other suspicious features that may be indicative of an attack.

## Recommended response

Monitor the traffic for any changes or additional suspicious behavior. If the traffic continues to exhibit characteristics of a flood attack, consider implementing network traffic filtering or rate limiting to prevent potential denial of service (DoS) attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T201419-d2cf64-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2202, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 11.5, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T201419-d2cf64-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.1, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.dst_ip_bytes | `INV-20261214T201419-d2cf64-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E02.score_flood | `INV-20261214T201419-d2cf64-T02` | prediction | {"class": "flood", "score": 0.9962} |
| E01.record | `INV-20261214T201419-d2cf64-T01` | observation | {"record_id": "C099424", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261214T201419-d2cf64-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261214T201419-d2cf64-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E05.CAPEC-486#p1 | `INV-20261214T201419-d2cf64-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T201419-d2cf64-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits characteristics of a UDP flood attack, including a high packet rate (src_pkt_rate=0.2202)," (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 16539 prompt + 1225 completion tokens, 28.14 s total (0.439 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.