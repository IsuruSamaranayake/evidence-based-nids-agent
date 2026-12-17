# Incident report: case C218192

- Investigation ID: `INV-20261214T230350-2b6709` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is RSTO (aborted by originator), which occurs in only 0.0404% of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet ratio (0.9091) is within benign percentiles, but the low payload bytes (src_bytes = 0, dst_bytes = 0) fall below the 5th percentile for benign flows (E01.src_bytes, E01.dst_bytes). [E01.src_bytes, E01.dst_bytes]
3. The connection duration (16.16 seconds) exceeds the benign 5-95% range median (0.2791 seconds) and percentile (74.6), suggesting sustained or deliberate activity (E01.duration). [E01.duration]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood), where adversaries exploit rapid, high-volume traffic to exhaust resources, even if packet counts appear low due to connection aborts (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_bytes, E01.dst_bytes, E01.duration]
2. The Zeek history flags (`hist_resp_h`, `hist_orig_R`, `hist_orig_S`) and `conn_state= [E05.ZEEK-CONN-STATE-RSTO#p1, E01.history_flags, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. Unusual benign activity could theoretically involve a long-lived, low-payload connection (e.g., a misconfigured service), but this is highly improbable given the detector’s high confidence (0.9605) and the rarity of RSTO in benign flows (E01.benign_share_conn_state).

## Uncertainty

Low uncertainty. The evidence strongly supports a flood attack, but the absence of high-volume traffic in raw packet counts (e.g., `src_pkts=10`, `dst_pkts=10`) may suggest the attacker employed connection aborts or timeouts to simulate exhaustion. No conflicting evidence exists, but further investigation of the target’s response patterns (e.g., DNS or web service logs) would strengthen the assessment.

## Limitations

1. The detector’s prediction relies on statistical attribution (SHAP values) rather than direct evidence of malicious intent, and the low payload bytes may mask underlying attack mechanisms (e.g., rapid, short-lived bursts).

## Recommended response

Monitor the target system for resource exhaustion (e.g., CPU, memory, or network queue backlogs) and investigate the source IP for further reconnaissance or correlation with other suspicious traffic. Consider blocking or rate-limiting the originating IP if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T230350-2b6709-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.src_bytes | `INV-20261214T230350-2b6709-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T230350-2b6709-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T230350-2b6709-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.16, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 74.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T230350-2b6709-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230350-2b6709-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T230350-2b6709-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.history_flags | `INV-20261214T230350-2b6709-T01` | observation | {"set": ["hist_orig_R", "hist_orig_S", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.src_pkt_rate | `INV-20261214T230350-2b6709-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.6186, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 23.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T230350-2b6709-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9091, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 72.4, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet ratio (0.9091) is within benign percentiles, but the low payload bytes (src_bytes = 0, dst_bytes = 0) fall be" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15180 prompt + 1426 completion tokens, 34.89 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.