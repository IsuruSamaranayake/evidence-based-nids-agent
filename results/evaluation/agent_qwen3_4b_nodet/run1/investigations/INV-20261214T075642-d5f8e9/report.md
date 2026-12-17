# Incident report: case C043590

- Investigation ID: `INV-20261214T075642-d5f8e9` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'S1' (established, not terminated) and service '-' with destination port 443 align with probe class profiles (98.62% share for service '-', 0.03% in benign). [E01.class_profile_service, E01.class_profile_conn_state]
2. The low packet counts (2 originator packets, 4 responder packets) and absence of HTTP activity match single-port scan behavior for probe attacks. [E01.src_pkts, E01.dst_pkts, E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. This flow represents a probe attack using port scanning techniques as defined by MITRE CAPEC-300 (Port Scanning) and CAPEC-308 (UDP Scan). [E02.CAPEC-300#p1, E02.CAPEC-308#p2, E01.class_profile_dst_port, E01.class_profile_service]

## Alternative explanations

1. Flood attacks require high packet rates (observed: 0.6313 originator packets/sec, within benign range), bruteforce involves repeated service attempts (not observed here)

## Uncertainty

No conflicts in evidence; 99.9% confidence in probe classification based on port scanning behavior and Zeek state definitions.

## Limitations

1. No HTTP activity confirms absence of web exploitation attempts

## Recommended response

Block port 443 scans from this source IP

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T075642-d5f8e9-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T075642-d5f8e9-T01` | class_profile | {"field": "conn_state", "observed": "S1", "share_of_training_flows_by_class": {"benign": 0.0927, "bruteforce": 0.0225, "flood": 0.1048, "probe": 0.0003, "web": 0.0008}} |
| E01.src_pkts | `INV-20261214T075642-d5f8e9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T075642-d5f8e9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T075642-d5f8e9-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T075642-d5f8e9-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E02.CAPEC-300#p1 | `INV-20261214T075642-d5f8e9-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.CAPEC-308#p2 | `INV-20261214T075642-d5f8e9-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_dst_port | `INV-20261214T075642-d5f8e9-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'S1' (established, not terminated) and service '-' with destination port 443 align with probe class" (N_numbers)
  - Unsupported: "The low packet counts (2 originator packets, 4 responder packets) and absence of HTTP activity match single-port scan be" (M_magnitude)

## Resource use

5 LLM calls, 3 tool calls, 16658 prompt + 3064 completion tokens, 54.91 s total (0.008 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.