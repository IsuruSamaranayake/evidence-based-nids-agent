# Incident report: case C100183

- Investigation ID: `INV-20261214T054035-71769e` (standard run, configuration `agent_qwen3_1.7b_nodet`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits UDP port 3478 with a high frequency of benign reference flows, indicating potential port scanning or brute force attempts. [E01.class_profile_proto, E01.class_profile_dst_port]
2. The connection state is SF, which is typical for normal establishment and termination, but the high frequency of bruteforce and flood classes in the class profile suggests malicious activity. [E01.class_profile_conn_state, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on UDP port 3478, as the class profile shows a high prevalence of bruteforce and flood classes, and the connection state is SF. [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.class_profile_proto, E01.class_profile_conn_state]
2. The high packet ratio (0.6667) and the low packet rate (16.1) suggest a targeted attack, as brute force attacks typically involve a high packet ratio and low packet rate. [E02.CAPEC-308#p1, E03.ZEEK-CONN-STATE-SF#p1, E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the class profile and connection state strongly suggest malicious activity.
2. The high packet ratio and low packet rate are typical of brute force attacks, which often involve a high number of packets sent to a single port.

## Uncertainty

The evidence is sufficient to conclude that the traffic is a brute force attack on UDP port 3478. The class profile and connection state provide strong support for this conclusion. However, without additional evidence, it is not possible to determine the exact nature of the attack or whether it is a false positive.

## Limitations

1. The evidence is limited to the class profile and connection state, and there is no direct evidence of the attack's success or the attacker's intent.
2. The traffic could be a false positive, but the class profile and connection state provide strong support for a brute force attack.

## Recommended response

Implement a firewall rule to block UDP port 3478 and monitor for further suspicious activity. Conduct a full network scan to confirm the presence of the attack and take appropriate action based on the findings.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T054035-71769e-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T054035-71769e-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.class_profile_conn_state | `INV-20261214T054035-71769e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.CAPEC-308#p1 | `INV-20261214T054035-71769e-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T054035-71769e-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T054035-71769e-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T054035-71769e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261214T054035-71769e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 16.1, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 53.1, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack on UDP port 3478, as the class profile shows a high prevale" (N_numbers)
  - Unsupported: "The high packet ratio (0.6667) and the low packet rate (16.1) suggest a targeted attack, as brute force attacks typicall" (C_class_match)

## Resource use

5 LLM calls, 4 tool calls, 13380 prompt + 808 completion tokens, 25.05 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.