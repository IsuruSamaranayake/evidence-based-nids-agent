# Incident report: case C187065

- Investigation ID: `INV-20261214T052643-b1b804` (standard run, configuration `agent_qwen3_1.7b_nodet`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high share of benign reference flows for the 'web' class, with the 'ssl' service and 'tcp' protocol showing significant deviations from normal behavior. [E01.class_profile_service, E01.class_profile_proto, E01.class_profile_conn_state]
2. The connection state is 'SF' (Established), which is typically associated with normal service discovery and is not indicative of an attack. [E01.record, E01.duration, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic matches the characteristics of a web service discovery attack, as indicated by the high share of 'web' class flows and the 'ssl' service usage. [E02.CAPEC-300#p1, E02.CAPEC-308#p2, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The 'SF' connection state and the high share of 'web' class flows suggest that the traffic is being used to discover services on a remote target, which is a common tactic in web service discovery attacks. [E02.ATTACK-T1046#p1, E01.record, E01.duration, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be legitimate if it is part of a normal web service discovery process, but the high share of 'web' class flows and the 'ssl' service usage are suspicious.
2. The 'SF' connection state is typically associated with normal service discovery, but the high share of 'web' class flows and the 'ssl' service usage suggest that the traffic is being used to discover services on a remote target, which is a common tactic in web service discovery attacks.

## Uncertainty

The traffic appears to be part of a web service discovery attack, but the evidence is limited and the classification is not definitive. The 'SF' connection state is typically associated with normal service discovery, but the high share of 'web' class flows and the 'ssl' service usage are suspicious. The evidence is insufficient to confirm whether the traffic is an attack or a normal process.

## Limitations

1. The evidence is limited and does not provide enough information to confirm whether the traffic is an attack or a normal process.
2. The 'SF' connection state is typically associated with normal service discovery, but the high share of 'web' class flows and the 'ssl' service usage are suspicious.

## Recommended response

Monitor the traffic for any signs of further exploitation or unauthorized access. Consider implementing additional security measures to prevent unauthorized service discovery and protect against potential vulnerabilities.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T052643-b1b804-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_proto | `INV-20261214T052643-b1b804-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261214T052643-b1b804-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.record | `INV-20261214T052643-b1b804-T01` | observation | {"record_id": "C187065", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADadfFrTrr", "dst_port": 443} |
| E01.duration | `INV-20261214T052643-b1b804-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 21.88, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.6, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T052643-b1b804-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E02.CAPEC-300#p1 | `INV-20261214T052643-b1b804-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.CAPEC-308#p2 | `INV-20261214T052643-b1b804-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E02.ATTACK-T1046#p1 | `INV-20261214T052643-b1b804-T02` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 13576 prompt + 853 completion tokens, 25.26 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.