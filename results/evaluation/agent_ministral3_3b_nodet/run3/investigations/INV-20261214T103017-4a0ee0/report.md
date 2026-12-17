# Incident report: case C213731

- Investigation ID: `INV-20261214T103017-4a0ee0` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP on port 8080, which aligns with the web class profile share of 0.9813 in training flows (E01.class_profile_service, E01.class_profile_dst_port). [E01.class_profile_service, E01.class_profile_dst_port]
2. The connection state 'RSTR' suggests a short-lived interaction, consistent with reconnaissance or probing activities rather than benign or full HTTP transactions (E01.record, E01.http_trans_depth). [E01.record, E01.http_trans_depth]
3. The packet ratio (0.8889) and packet rate (150.6 packets per second) are within benign ranges but the absence of a full HTTP transaction (e.g., a GET request with a response) and the reset state suggest probing behavior (E01.pkt_ratio_dst_src, E01.src_pkt_rate, E01.http_trans_depth). [E01.pkt_ratio_dst_src, E01.src_pkt_rate, E01.http_trans_depth]

## Security interpretation

1. The observed traffic resembles a **port scanning or service discovery probe** (e.g., checking for open ports or services on port 8080), which is a common reconnaissance technique in network attacks (E03.CAPEC-300#p1, E03.ATTACK-T1046#p1). [E03.CAPEC-300#p1, E03.ATTACK-T1046#p1, E01.class_profile_dst_port, E01.history_flags]

## Alternative explanations

1. The low packet/byte counts and benign protocol/service distribution could theoretically be benign if the port 8080 is non-standard or the system is not actively hosting web services, but the connection state and lack of full HTTP transaction strongly suggest probing activity.

## Uncertainty

The decision is **moderately certain** due to the absence of a full HTTP transaction (e.g., a GET request with a response) and the reset state, but additional context (e.g., whether port 8080 is standard for web services or if the system is under active attack) would improve confidence. The lack of a full transaction and the short-lived nature of the connection are key indicators, but no definitive payload or response body was captured.

## Limitations

1. No evidence of malicious payloads, error responses, or repeated attempts (e.g., brute-force), which could further validate the probe classification. The benign share of the protocol/service (0.0343) and connection state (0.0237) in the class profile supports the probe hypothesis but does not rule it

## Recommended response

Monitor for additional probing activity on port 8080 or related ports. If this is part of a larger attack, investigate whether other ports or services are being targeted. Consider deploying additional security controls (e.g., rate limiting, WAF rules) to mitigate potential probing or reconnaissance efforts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T103017-4a0ee0-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_dst_port | `INV-20261214T103017-4a0ee0-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.record | `INV-20261214T103017-4a0ee0-T01` | observation | {"record_id": "C213731", "proto": "tcp", "service": "http", "conn_state": "RSTR", "history": "ShADTar", "dst_port": 8080} |
| E01.http_trans_depth | `INV-20261214T103017-4a0ee0-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T103017-4a0ee0-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8889, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 71.4, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261214T103017-4a0ee0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 150.6, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 72.8, "position": "within benign 5-95% range"} |
| E03.CAPEC-300#p1 | `INV-20261214T103017-4a0ee0-T03` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.ATTACK-T1046#p1 | `INV-20261214T103017-4a0ee0-T03` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T103017-4a0ee0-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_h", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 3 tool calls, 9926 prompt + 1215 completion tokens, 29.34 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.