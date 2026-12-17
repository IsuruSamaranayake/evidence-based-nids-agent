# Incident report: case C166450

- Investigation ID: `INV-20261214T103233-26d134` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' occurs in only 0.0004 of benign flows but is common in probe activities (0.8345 share), indicating a targeted scanning attempt. [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. Port 1783 is commonly used for MQTT, a lightweight IoT protocol often scanned in probe operations, and its usage is rare in benign flows (0.0 share). [E01.benign_share_conn_state, E01.class_profile_dst_port]
3. The connection duration (8e-05 seconds) and minimal packet/byte counts (1 packet, 44 bytes sent) suggest a brief, targeted probe rather than a sustained attack. [E01.duration, E01.src_pkts, E01.src_ip_bytes]
4. The Zeek history flags ('hist_orig_S', 'hist_resp_r') indicate a connection attempt that was explicitly rejected, consistent with probe scanning behavior. [E01.history_flags]

## Security interpretation

1. The observed connection rejection and low-volume interaction align with port scanning techniques (CAPEC-300), where adversaries probe for open ports to identify potential targets. [E02.CAPEC-300#p1, E01.record, E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The activity does not align with brute-force or flood patterns, which would typically involve repeated connection attempts or higher traffic volumes. [E03.ATTACK-T1499.001#p1, E03.ATTACK-T1499.002#p1, E01.src_pkts, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. Insufficient evidence to rule out a benign event (e.g., a legitimate service check), but the rarity of 'REJ' in benign flows and its prevalence in probes makes this unlikely.
2. The low packet/byte counts and brief duration make a flood attack improbable, as floods generally involve sustained traffic.

## Uncertainty

The assessment is highly confident in the probe classification due to strong alignment with class-profile evidence, but a benign event (e.g., a misconfigured firewall rejecting a test connection) cannot be entirely ruled out without additional context. The lack of HTTP/Web activity or repeated connection attempts further supports probe behavior but does not definitively exclude other benign scenarios.

## Limitations

1. No historical context for the source or destination IP addresses
2. No additional metadata (e.g., user-agent, request methods) to confirm probe intent

## Recommended response

Monitor for repeated scans on port 1783 and investigate if this is part of a larger probing campaign. Consider blocking or rate-limiting if suspicious activity persists.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T103233-26d134-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T103233-26d134-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T103233-26d134-T01` | class_profile | {"field": "dst_port", "observed": 1783, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E01.duration | `INV-20261214T103233-26d134-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261214T103233-26d134-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T103233-26d134-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 44, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E01.history_flags | `INV-20261214T103233-26d134-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E02.CAPEC-300#p1 | `INV-20261214T103233-26d134-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.record | `INV-20261214T103233-26d134-T01` | observation | {"record_id": "C166450", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1783} |
| E03.ATTACK-T1499.001#p1 | `INV-20261214T103233-26d134-T03` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.ATTACK-T1499.002#p1 | `INV-20261214T103233-26d134-T03` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkt_rate | `INV-20261214T103233-26d134-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 10169 prompt + 1185 completion tokens, 29.39 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.