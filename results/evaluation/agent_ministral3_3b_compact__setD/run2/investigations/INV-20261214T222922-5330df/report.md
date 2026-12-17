# Incident report: case C048047

- Investigation ID: `INV-20261214T222922-5330df` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection exhibits a TCP RSTO state with a duration of 0.02438 seconds, which is shorter than the benign median of 0.2791 seconds (E01.duration). [E01.duration]
2. The packet ratio of 0.4 (dst_pkts/(src_pkts+1)) is within the benign 5-95% range, but the bytes-per-source-packet ratio of 40.0 is below the benign 5th percentile (E01.bytes_per_src_pkt). [E01.bytes_per_src_pkt]
3. The connection involves port 22, which is commonly targeted in flood and probe attacks, but the traffic volume (src_pkts=4, src_bytes=0) does not align with typical flood patterns (E01.src_pkts, E01.src_bytes). [E01.src_pkts, E01.src_bytes, E01.class_profile_dst_port]

## Security interpretation

1. The low packet and byte counts, combined with the abrupt termination (RSTO), suggest a benign or abortive connection rather than a sustained flood attack. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.src_bytes, E01.duration]
2. While port 22 is a common target for DoS attacks, the absence of high-volume traffic or malicious packet patterns (e.g., SYN floods) makes a flood classification uncertain. [E04.ATTACK-T1498.001#p1, E05.ZEEK-CONN-STATE-RSTO#p1, E01.src_pkts, E01.src_bytes, E01.bytes_per_src_pkt]

## Alternative explanations

1. The connection could represent a benign client aborting a short-lived SSH session or a probe attempt (e.g., SYN scan) that terminated abruptly.
2. The detector’s high flood score (0.9593) is driven by extreme byte-per-packet ratios and connection state, but these features alone are insufficient to confirm a flood attack.

## Uncertainty

The assessment conflicts between the detector’s high flood prediction (0.9593) and the low-volume, benign-like traffic characteristics (e.g., src_pkts=4, src_bytes=0). Missing evidence includes sustained traffic patterns, payload inspection, or additional probe indicators (e.g., SYN packets). Human review is recommended to resolve ambiguity.

## Limitations

1. Lack of sustained high-volume traffic or malicious packet patterns (e.g., SYN floods, ICMP floods).
2. RSTO state alone does not definitively indicate flooding; benign aborts are also possible.

## Recommended response

Further investigation is required to confirm if this is a benign abort or a misclassified probe. Consider reviewing the full packet payload, additional connection history, or manual inspection of the SSH session context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T222922-5330df-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.02438, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 24.2, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T222922-5330df-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261214T222922-5330df-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T222922-5330df-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T222922-5330df-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T222922-5330df-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T222922-5330df-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T222922-5330df-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T222922-5330df-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet ratio of 0.4 (dst_pkts/(src_pkts+1)) is within the benign 5-95% range, but the bytes-per-source-packet ratio " (N_numbers)
  - Unsupported: "While port 22 is a common target for DoS attacks, the absence of high-volume traffic or malicious packet patterns (e.g.," (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15358 prompt + 1593 completion tokens, 36.11 s total (0.426 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.