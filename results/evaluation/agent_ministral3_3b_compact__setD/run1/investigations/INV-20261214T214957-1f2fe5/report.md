# Incident report: case C077225

- Investigation ID: `INV-20261214T214957-1f2fe5` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a connection state of SF, which is common in benign web traffic but occurs in only 0.0343 of benign reference flows (E01.benign_share_service, E01.benign_share_conn_state). [E01.benign_share_service, E01.benign_share_conn_state]
2. The connection duration (0.2443s) and packet metrics (6 src_pkts, 5 dst_pkts) fall within benign 5-95% ranges, despite HTTP GET usage (`is_GET_mthd=1`) exceeding the benign 95th percentile (E01.duration, E01.src_pkts, E01.dst_pkts, E01.is_GET_mthd). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.is_GET_mthd]

## Security interpretation

1. While HTTP GET usage and error status (`http_status_error=1`) are above benign thresholds, the overall connection metrics (duration, packet counts, bytes) are consistent with benign HTTP activity (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E04.CAPEC-469#p1, E01.duration, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The high `files_total_bytes` (459) and `bytes_per_dst_pkt` (190.8) exceed benign thresholds but are not definitive for malicious intent (E01.files_total_bytes, E01.bytes_per_dst_pkt).
2. The detector’s prediction of ‘web’ (0.9996) relies on SHAP values for HTTP-specific features, but these may reflect benign web interactions rather than exploitation (E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd).

## Uncertainty

Moderate. The HTTP GET and error status flag the flow as suspicious, but benign metrics (duration, packet counts) and the absence of brute-force/flood indicators reduce confidence in an attack (E01.duration, E01.src_pkts, E01.class_profile_proto).

## Limitations

1. Lack of additional context (e.g., user behavior, application logs) prevents ruling out benign activity like API calls or automated checks.
2. The detector’s classification is model-dependent; real-world intent cannot be inferred solely from SHAP values (E03.explanation).

## Recommended response

Classify as benign unless further investigation confirms anomalous payloads or repeated suspicious activity. Monitor for follow-up HTTP requests with error codes or large payloads.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T214957-1f2fe5-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T214957-1f2fe5-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T214957-1f2fe5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2443, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T214957-1f2fe5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T214957-1f2fe5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T214957-1f2fe5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T214957-1f2fe5-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_bytes | `INV-20261214T214957-1f2fe5-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T214957-1f2fe5-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "While HTTP GET usage and error status (`http_status_error=1`) are above benign thresholds, the overall connection metric" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 19204 prompt + 2031 completion tokens, 42.64 s total (0.458 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.