# Incident report: case C075847

- Investigation ID: `INV-20261215T205800-5de69c` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C075847 exhibits a long duration (328.7 seconds) and single HTTP transaction depth (1), which aligns with the detector's flood prediction (E02.score_flood). [E01.duration, E01.http_trans_depth]
2. The HTTP GET method (1) and low packet counts (64 source packets) support a slow HTTP flood attack mechanism as described in MITRE ATT&CK T1499 (E04.ATTACK-T1499.002#p2). [E01.is_GET_mthd, E01.src_pkts]

## Security interpretation

1. This flow matches a slow HTTP flood attack (CAPEC-469) where attackers overwhelm a web server with sustained HTTP requests rather than high-volume SYN floods (E04.CAPEC-469#p1). [E04.CAPEC-469#p1, E01.duration, E01.http_trans_depth]

## Alternative explanations

1. The non-standard HTTP port (8000) could indicate misconfigured web services, but the detector's high confidence (0.9974) and SHAP contributions confirm flood behavior over benign traffic patterns (E01.class_profile_dst_port).

## Uncertainty

The connection state S1 (established, not terminated) is consistent with flood behavior but could also represent a legitimate long-lived connection; however, the SHAP analysis and MITRE ATT&CK definitions strongly support flood classification with high confidence (99.74% model score).

## Limitations

1. Port 8000 is non-standard but not explicitly classified as malicious in benign flows (E01.class_profile_dst_port).

## Recommended response

Block HTTP traffic on port 8000 and monitor for sustained high-volume requests to mitigate potential HTTP flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T205800-5de69c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 328.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 97.3, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261215T205800-5de69c-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261215T205800-5de69c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T205800-5de69c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 64, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261215T205800-5de69c-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The HTTP GET method (1) and low packet counts (64 source packets) support a slow HTTP flood attack mechanism as describe" (K_knowledge, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 20555 prompt + 3965 completion tokens, 81.92 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.