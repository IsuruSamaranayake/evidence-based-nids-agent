# Incident report: case C043590

- Investigation ID: `INV-20261214T093332-714d29` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state `S1` (established but not terminated) and HTTP-like flags (`hist_resp_h`) suggest a potential flood attempt, though benign long-lived connections can also exhibit similar states. [E01.record, E01.history_flags]
2. The low packet and byte counts (`src_pkts=2`, `dst_pkts=4`, `src_bytes=0`, `dst_bytes=0`) are inconsistent with typical flood attack volumes, which often exceed thousands of packets. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The detector’s SHAP analysis highlights `bytes_per_dst_pkt` (52.0) and `hist_resp_d` (0) as contributing to the flood prediction, but these values are not definitive indicators of malicious traffic. [E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Security interpretation

1. The traffic could represent a benign long-lived connection (e.g., HTTPS) or a low-volume flood attempt targeting OS/network resources (MITRE ATT&CK T1499.001/002). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.record, E01.duration, E01.src_pkts]

## Alternative explanations

1. The connection could also be a benign long-lived session (e.g., HTTPS) with incomplete termination, given the `S1` state and HTTP flags.
2. The low packet/byte counts may indicate a misclassified benign flow with similar statistical properties to a flood.

## Uncertainty

The evidence is borderline and conflicting: while the detector predicts flood (score 0.5181), the observed traffic metrics (e.g., `src_pkts=2`, `dst_pkts=4`) are far below typical flood thresholds. Missing evidence includes explicit attack patterns (e.g., repeated requests, SYN floods) and no definitive indicators of malicious intent. **Human review is recommended** to resolve ambiguity.

## Limitations

1. The detector’s SHAP explanation does not account for contextual factors (e.g., network context, prior attack patterns).
2. The benign percentile for `bytes_per_src_pkt` (17.7) and `pkt_ratio_dst_src` (87.0) suggests some overlap with flood-like behavior, but not decisively.

## Recommended response

Further investigation is required to confirm or refute the flood hypothesis. Consider cross-referencing with other network traffic, user activity logs, or endpoint behavior to validate the decision.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T093332-714d29-T01` | observation | {"record_id": "C043590", "proto": "tcp", "service": "-", "conn_state": "S1", "history": "Sh", "dst_port": 443} |
| E01.history_flags | `INV-20261214T093332-714d29-T01` | observation | {"set": ["hist_orig_S", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.src_pkts | `INV-20261214T093332-714d29-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T093332-714d29-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T093332-714d29-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T093332-714d29-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T093332-714d29-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0459, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261214T093332-714d29-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0547, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T093332-714d29-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T093332-714d29-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261214T093332-714d29-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.167, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 60.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet and byte counts (`src_pkts=2`, `dst_pkts=4`, `src_bytes=0`, `dst_bytes=0`) are inconsistent with typical " (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11782 prompt + 1230 completion tokens, 30.74 s total (0.648 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.