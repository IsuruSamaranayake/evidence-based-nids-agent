# Incident report: case C179814

- Investigation ID: `INV-20261214T233049-921324` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 147.8 seconds exceeds the benign 5-95% range (0.000422–225.4 seconds) and is above the 93.4th percentile, indicating sustained activity typical of a flood attack. [E01.duration]
2. The originator sent 2494 packets and 2,902,674 IP bytes, both far exceeding the benign 95th percentiles (6–132 packets and 320–32,420 bytes), strongly suggesting excessive traffic volume. [E01.src_pkts, E01.src_ip_bytes]
3. The Zeek history string `DTaTdtATtTfRR` includes multiple originator-initiated flags (`hist_orig_A`, `hist_orig_D`, `hist_orig_T`), consistent with rapid, repeated packet bursts often seen in flooding attacks. [E01.history_flags]

## Security interpretation

1. The observed traffic volume and duration align with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood), where adversaries flood network resources to cause denial-of-service. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.src_ip_bytes, E01.duration]
2. The detector’s SHAP analysis (E03.explanation) highlights `src_pkts`, `src_bytes`, and `duration` as the strongest contributing features to the flood classification, reinforcing the likelihood of a DoS attack. [E04.ATTACK-T1498.001#p1, E03.shap_src_pkts, E03.shap_src_bytes, E03.shap_duration]

## Alternative explanations

1. The `RSTO` connection state (E01.record) could theoretically indicate a failed or terminated flood attempt, but the extreme volume and duration make alternative benign explanations unlikely.

## Uncertainty

No conflicting evidence exists for benign or other attack classes (e.g., probe, web). The detector’s strong margin (0.8963 vs. benign 0.0117) and SHAP contributions (E02.prediction, E03.explanation) reduce uncertainty, but the absence of real-world context (e.g., target system state) remains a minor limitation.

## Limitations

1. No contextual evidence of the target system’s resource exhaustion or operational impact beyond the flow itself.

## Recommended response

Investigate the target system for signs of resource exhaustion (e.g., CPU spikes, memory saturation) and correlate with this flow to confirm DoS impact. Monitor for repeated similar flows to assess persistence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T233049-921324-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 147.8, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T233049-921324-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2494, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 98.9, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261214T233049-921324-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 2902674, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 99.4, "position": "above benign 95th percentile"} |
| E01.history_flags | `INV-20261214T233049-921324-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_R", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T233049-921324-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T233049-921324-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T233049-921324-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_src_pkts | `INV-20261214T233049-921324-T03` | explanation | {"feature": "src_pkts", "value": 2494, "contribution": 0.0365, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_bytes | `INV-20261214T233049-921324-T03` | explanation | {"feature": "src_bytes", "value": 1294490, "contribution": 0.0333, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T233049-921324-T03` | explanation | {"feature": "duration", "value": 147.8, "contribution": 0.0719, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15313 prompt + 1186 completion tokens, 32.62 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.