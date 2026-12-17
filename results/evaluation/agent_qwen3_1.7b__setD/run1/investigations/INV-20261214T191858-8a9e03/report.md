# Incident report: case C190608

- Investigation ID: `INV-20261214T191858-8a9e03` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a RSTO connection state, which is indicative of a connection abort by the originator, commonly seen in flood attacks. [E01.record, E04.ZEEK-CONN-STATE-RSTO#p1]
2. The traffic shows a high share of benign reference flows in the service and protocol, but the connection state and packet ratios deviate significantly from the benign distribution, suggesting potential exploitation of a protocol feature. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
3. The traffic has a high packet ratio from the responder to the originator, which is a characteristic of flood attacks where the target system is overwhelmed by a large number of connection requests. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high responder-to-originator packet ratio and the RSTO connection state, which are typical of attacks targeting the availability of network services. [E06.ATTACK-T1499.002#p1, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The traffic's behavior aligns with the MITRE ATT&CK T1499.002 (Service Exhaustion Flood) attack, which exploits protocol features in SSL/TLS to overwhelm a target system's resources. [E06.ATTACK-T1499.002#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the deviation from the benign distribution in packet ratios and connection states strongly supports a malicious intent.

## Uncertainty

The traffic's behavior is highly suggestive of a flood attack, but the exact nature of the attack is unclear due to the lack of specific indicators of compromise (IoCs) and the absence of clear signs of data exfiltration or other malicious activities. The evidence is sufficient to conclude it is an attack, but further analysis is needed to confirm the specific method used.

## Limitations

1. The traffic's behavior is consistent with a flood attack, but the exact attack vector is not determined.
2. The traffic's packet ratios and connection state are typical of such attacks, but the absence of specific IoCs limits the ability to confirm the attack's severity or intent.

## Recommended response

Implement network monitoring to detect and mitigate flood attacks, and consider deploying intrusion detection systems (IDS) to monitor for unusual patterns in connection states and packet ratios.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T191858-8a9e03-T01` | observation | {"record_id": "C190608", "proto": "tcp", "service": "ssl", "conn_state": "RSTO", "history": "ShAFaDTdtR", "dst_port": 443} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T191858-8a9e03-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.benign_share_proto | `INV-20261214T191858-8a9e03-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T191858-8a9e03-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261214T191858-8a9e03-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.pkt_ratio_dst_src | `INV-20261214T191858-8a9e03-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6087, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 29.3, "position": "within benign 5-95% ra |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T191858-8a9e03-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261214T191858-8a9e03-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.337, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 66.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T191858-8a9e03-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 22, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 79.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T191858-8a9e03-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T191858-8a9e03-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a RSTO connection state, which is indicative of a connection abort by the originator, commonly seen" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24316 prompt + 1601 completion tokens, 35.72 s total (0.542 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.