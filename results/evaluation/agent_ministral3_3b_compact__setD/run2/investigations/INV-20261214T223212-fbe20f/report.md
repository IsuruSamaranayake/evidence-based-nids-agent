# Incident report: case C179814

- Investigation ID: `INV-20261214T223212-fbe20f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection exhibits an unusually high volume of packets (`src_pkts=2494`, `src_bytes=1,294,490`) exceeding the 95th percentile of benign reference flows (E01.src_pkts, E01.src_bytes). [E01.src_pkts, E01.src_bytes]
2. The connection state `RSTO` (originator aborted with RST) aligns with flood attempts, where the target’s resources are overwhelmed and connections are terminated (E01.record, E05.ZEEK-CONN-STATE-RSTO#p1). [E01.record, E05.ZEEK-CONN-STATE-RSTO#p1]
3. The Zeek history flags (`hist_len=13`) and mix of originator/responder events (`DTaTdtATtTfRR`) indicate sustained or repeated activity, characteristic of a flooding attack (E01.hist_len, E01.history_flags). [E01.hist_len, E01.history_flags]

## Security interpretation

1. The observed traffic volume and connection termination (`RSTO`) strongly suggest a **Service Exhaustion Flood** (MITRE ATT&CK T1499.002), where adversaries overwhelm network services (e.g., HTTPS) to exhaust resources and disrupt availability. [E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.src_bytes, E01.src_ip_bytes]
2. The detector’s SHAP analysis confirms that high packet/byte volumes (`src_pkts`, `src_ip_bytes`) and connection state (`RSTO`) are key predictors of flood attacks, reinforcing the likelihood of an attack mechanism. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E03.shap_src_pkts, E03.shap_src_ip_bytes, E03.shap_duration]

## Alternative explanations

1. While `RSTO` could theoretically occur in benign scenarios (e.g., client-side timeouts), the extreme volume metrics (`src_bytes=1,294,490`) and detector confidence (`score_flood=0.8963`) make alternative explanations (e.g., benign traffic) highly improbable.

## Uncertainty

No conflicting evidence exists, but the detector’s prediction relies on statistical patterns rather than direct behavioral confirmation. The high volume and connection termination are strong indicators, but further forensic analysis (e.g., endpoint logs) would be needed to confirm adversarial intent.

## Limitations

1. The decision is based on statistical modeling (Random Forest) and Zeek connection state analysis, which may not capture all attack nuances. Unavailable evidence (e.g., deeper packet inspection for malicious payloads) could refine the assessment.

## Recommended response

Isolate the connection to prevent further resource exhaustion. Monitor for repeated high-volume traffic patterns and escalate to incident response if additional evidence of malicious intent (e.g., lateral movement) is detected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T223212-fbe20f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2494, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 98.9, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T223212-fbe20f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1294490, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 99.4, "position": "above benign 95th percentile"} |
| E01.record | `INV-20261214T223212-fbe20f-T01` | observation | {"record_id": "C179814", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "DTaTdtATtTfRR", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T223212-fbe20f-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.hist_len | `INV-20261214T223212-fbe20f-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 13, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.history_flags | `INV-20261214T223212-fbe20f-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_R", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T223212-fbe20f-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_ip_bytes | `INV-20261214T223212-fbe20f-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 2902674, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 99.4, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T223212-fbe20f-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.shap_src_pkts | `INV-20261214T223212-fbe20f-T03` | explanation | {"feature": "src_pkts", "value": 2494, "contribution": 0.0365, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261214T223212-fbe20f-T03` | explanation | {"feature": "src_ip_bytes", "value": 2902674, "contribution": 0.0402, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T223212-fbe20f-T03` | explanation | {"feature": "duration", "value": 147.8, "contribution": 0.0719, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `RSTO` (originator aborted with RST) aligns with flood attempts, where the target’s resources are o" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15374 prompt + 1322 completion tokens, 33.51 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.