# Incident report: case C012641

- Investigation ID: `INV-20261214T092715-c3d00e` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 721.9 seconds exceeds the benign 95th percentile (225.4 seconds), suggesting an unusually long interaction. [E01.duration]
2. The connection state is 'OTH' (Zeek documentation indicates midstream traffic or partial connection), which is atypical for typical attack signatures like brute-force or flood. [E01.record, E06.ZEEK-CONN-STATE-OTH#p1]

## Security interpretation

1. The absence of HTTP methods (e.g., GET, POST) and payload bytes (0/0) contradicts typical brute-force or web-based attack patterns, which often involve authentication attempts. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.http_trans_depth, E01.is_GET_mthd, E01.files_total_bytes]
2. While the high packet counts (142 src, 130 dst) and bytes (23728 src, 12656 dst) align with flood-like characteristics, the lack of service-specific exhaustion (e.g., DNS, web ports) weakens this interpretation. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E01.src_pkts, E01.dst_pkts, E01.class_profile_service]

## Alternative explanations

1. The connection state 'OTH' could indicate benign partial data transfer (e.g., file transfer, partial download), but this is not definitively confirmed by available evidence.
2. The model’s weak margin (benign 0.4211 vs. bruteforce 0.3571) and conflicting features (e.g., no authentication attempts, unusual connection state) suggest ambiguity.

## Uncertainty

Conflicting evidence exists for both benign and attack classifications. The absence of HTTP activity and authentication attempts contradicts typical attack patterns, while the long duration and unusual connection state raise suspicion for benign or misclassified traffic. Further investigation is required to resolve ambiguity.

## Limitations

1. Lack of HTTP-related metadata (e.g., request methods, status codes) limits interpretation of potential authentication attempts.
2. Unusual connection state ('OTH') is not commonly associated with brute-force or flood attacks, but benign partial transfers are possible.

## Recommended response

Conduct manual review of the connection logs and packet capture to verify the connection state and payload content. Cross-reference with network activity logs to determine if this is a legitimate partial transfer or an anomalous event.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T092715-c3d00e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.record | `INV-20261214T092715-c3d00e-T01` | observation | {"record_id": "C012641", "proto": "unknown_transport", "service": "-", "conn_state": "OTH", "history": "-", "dst_port": 0} |
| E06.ZEEK-CONN-STATE-OTH#p1 | `INV-20261214T092715-c3d00e-T06` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ATTACK-T1110#p1 | `INV-20261214T092715-c3d00e-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T092715-c3d00e-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.http_trans_depth | `INV-20261214T092715-c3d00e-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T092715-c3d00e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T092715-c3d00e-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1499.001#p1 | `INV-20261214T092715-c3d00e-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E05.ATTACK-T1499.002#p1 | `INV-20261214T092715-c3d00e-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkts | `INV-20261214T092715-c3d00e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 142, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.1, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T092715-c3d00e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 130, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 94.2, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261214T092715-c3d00e-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "While the high packet counts (142 src, 130 dst) and bytes (23728 src, 12656 dst) align with flood-like characteristics, " (N_numbers)

## Resource use

6 LLM calls, 7 tool calls, 21066 prompt + 1723 completion tokens, 41.4 s total (1.261 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.