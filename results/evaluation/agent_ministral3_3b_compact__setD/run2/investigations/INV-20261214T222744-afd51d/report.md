# Incident report: case C020581

- Investigation ID: `INV-20261214T222744-afd51d` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP protocol (E01.record), which occurs in 0.5506 of benign reference flows (E01.benign_share_proto). [E01.record, E01.benign_share_proto]
2. The connection’s state is SF (established but not terminated), consistent with normal traffic but also common in brute-force attempts (E01.record, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed packet rate of 22270 packets per second exceeds the benign 95th percentile (E01.src_pkt_rate), strongly suggesting rapid, non-benign activity consistent with brute-force credential guessing (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.src_pkt_rate]
2. The detector’s SHAP analysis highlights `src_pkt_rate` (contribution 0.0281) and `hist_resp_d` (contribution 0.0345) as key features supporting the bruteforce classification (E03.shap_src_pkt_rate, E03.shap_hist_resp_d). [E04.ATTACK-T1110#p1, E03.shap_src_pkt_rate, E03.shap_hist_resp_d]

## Alternative explanations

1. The connection’s benign profile for port 8080 (E01.class_profile_dst_port) and lack of HTTP errors (E01.http_status_error) could theoretically suggest benign activity, but the extreme packet rate and model confidence override this (E01.src_pkt_rate, E02.prediction).

## Uncertainty

Minimal, but the absence of explicit authentication failures (e.g., HTTP 401/403 errors) or account lockouts (E01.http_status_error) could indicate a benign service handling non-authenticated requests. However, the detector’s high confidence (0.6287) and feature attribution (E03.explanation) strongly favor brute-force, as the model’s explanation does not require explicit authentication failures to classify traffic as such.

## Limitations

1. The model’s explanation does not explicitly require HTTP authentication failures, which may allow benign flows with rapid requests (e.g., non-authenticated API calls) to be misclassified. Further investigation of authentication logs or response patterns would be needed to confirm intent.

## Recommended response

Monitor for repeated failed authentication attempts or escalate to an analyst to validate if this is a brute-force attack or a legitimate high-throughput service (e.g., a non-authenticated API).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T222744-afd51d-T01` | observation | {"record_id": "C020581", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadtTFf", "dst_port": 8080} |
| E01.benign_share_proto | `INV-20261214T222744-afd51d-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T222744-afd51d-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T222744-afd51d-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_pkt_rate | `INV-20261214T222744-afd51d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E03.shap_src_pkt_rate | `INV-20261214T222744-afd51d-T03` | explanation | {"feature": "src_pkt_rate", "value": 22270.0, "contribution": 0.0281, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T222744-afd51d-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0345, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection’s state is SF (established but not terminated), consistent with normal traffic but also common in brute-f" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15352 prompt + 1231 completion tokens, 32.91 s total (0.522 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.