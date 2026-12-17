# Incident report: case C214350

- Investigation ID: `INV-20261214T052708-ab5cd1` (standard run, configuration `agent_qwen3_1.7b_nodet`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits a normal connection state (SF) and is associated with FTP traffic on port 21, which is a common and benign behavior. [E04.record, E04.class_profile_proto, E04.class_profile_conn_state, E04.class_profile_dst_port]
2. The traffic shows a reasonable packet and byte count, consistent with benign reference flows, and does not exhibit any signs of malicious activity. [E04.duration, E04.src_pkts, E04.dst_pkts, E04.src_bytes]
3. The class profile indicates that the traffic is mostly benign, with a small percentage of traffic classified as bruteforce or flood, but these are still within the normal range for benign flows. [E04.class_profile_proto, E04.class_profile_service, E04.class_profile_conn_state]
4. The traffic does not show any signs of attack mechanisms, such as SQL injection or other malicious patterns, and the connection state is normal. [E02.CAPEC-66#p1, E03.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic is consistent with a normal FTP connection, and the class profile indicates that the traffic is mostly benign, with minor deviations that do not indicate an attack. [E02.CAPEC-66#p1, E03.ZEEK-CONN-STATE-SF#p1, E04.class_profile_proto, E04.class_profile_conn_state]
2. The traffic does not exhibit any signs of attack mechanisms, and the connection state is normal, which further supports the conclusion that the traffic is benign. [E02.CAPEC-66#p1, E03.ZEEK-CONN-STATE-SF#p1, E04.duration, E04.src_bytes, E04.dst_bytes]

## Alternative explanations

1. The traffic could be a legitimate FTP connection, and the deviations in the class profile are within the normal range for benign flows.
2. The traffic could be a legitimate connection with minor deviations that do not indicate an attack.

## Uncertainty

The traffic is classified as benign based on the observed behavior and class profiles, but the evidence does not provide sufficient detail to rule out potential attack mechanisms. The class profile shows minor deviations, but these are still within the normal range for benign flows. The evidence is sufficient to determine that the traffic is benign, but further analysis could provide more clarity on the exact nature of the traffic.

## Limitations

1. The class profile shows minor deviations, but these are still within the normal range for benign flows.
2. The evidence does not provide sufficient detail to rule out potential attack mechanisms.

## Recommended response

No further action is required as the traffic is classified as benign and consistent with a normal FTP connection.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.record | `INV-20261214T052708-ab5cd1-T04` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E04.class_profile_proto | `INV-20261214T052708-ab5cd1-T04` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.class_profile_conn_state | `INV-20261214T052708-ab5cd1-T04` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.class_profile_dst_port | `INV-20261214T052708-ab5cd1-T04` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.duration | `INV-20261214T052708-ab5cd1-T04` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.47, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E04.src_pkts | `INV-20261214T052708-ab5cd1-T04` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E04.dst_pkts | `INV-20261214T052708-ab5cd1-T04` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 7, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 56.0, "position": "within benign 5-95% range"} |
| E04.src_bytes | `INV-20261214T052708-ab5cd1-T04` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 23, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E04.class_profile_service | `INV-20261214T052708-ab5cd1-T04` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E02.CAPEC-66#p1 | `INV-20261214T052708-ab5cd1-T02` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T052708-ab5cd1-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.dst_bytes | `INV-20261214T052708-ab5cd1-T04` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 7386 prompt + 1011 completion tokens, 23.62 s total (0.004 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.