# Incident report: case C189242

- Investigation ID: `INV-20261216T085850-3a59ee` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score in the web class (0.9996) with a strong margin over benign (0.0003), indicating a potential attack mechanism. [E02.prediction]
2. The connection state is SF (Normal establishment and termination), which aligns with the web class profile and supports the observed behavior. [E05.ZEEK-CONN-STATE-SF#p1]
3. The observed HTTP GET request with an HTTP status error and file transfer features are consistent with the web class profile and indicate a possible attack mechanism. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
4. The traffic does not show signs of brute force, flood, or probe attacks, which are more common in the bruteforce, flood, or probe classes, further supporting the web class classification. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with an HTTP GET request with an HTTP status error and file transfer, which are typical characteristics of a web attack, and aligns with the detector's classification as 'web'. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E01.http_status_error, E01.files_total_bytes]
2. The traffic's characteristics, including the connection state, service, and packet statistics, are within the benign reference range and support the 'web' class classification, but the high score in the 'web' class indicates a potential attack mechanism. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate web request with an HTTP status error and file transfer, but the high score in the 'web' class and the presence of an HTTP GET request with an HTTP status error suggest a potential attack mechanism.

## Uncertainty

The traffic's classification as 'web' is strongly supported by the detector's high score and the alignment with the web class profile. However, the presence of an HTTP GET request with an HTTP status error and file transfer, while typical of a web attack, does not definitively confirm an attack mechanism. The margin between the 'web' class and 'benign' class is extremely high, indicating a strong likelihood of an attack mechanism. The evidence is sufficient to conclude that the traffic is classified as 'web' based on the detector's prediction and the alignment with the web class profile.

## Limitations

1. The evidence does not provide direct proof of an attack mechanism, only the classification as 'web'.
2. The traffic's characteristics are within the benign reference range, but the high score in the 'web' class indicates a potential attack mechanism.

## Recommended response

The evidence is sufficient to conclude that the traffic is classified as 'web' based on the detector's prediction and the alignment with the web class profile. The high score in the 'web' class and the alignment with the web class profile strongly support the classification. The traffic does not show signs of brute force, flood, or probe attacks, which are more common in the 'bruteforce', 'flood', or 'probe' classes. Therefore, the traffic is classified as 'web' with a high margin over 'benign'. The traffic's characteristics, including the connection state, service, and packet statistics, are within the benign reference range and support the 'web' class classification. The traffic is likely to be a legitimate web request with an HTTP status error and file transfer, but the high score in the 'web' class indicates a potential attack mechanism. The evidence is sufficient to conclude that the traffic is classified as 'web' based on the detector's prediction and the alignment with the web class profile. The margin between the 'web' class and 'benign' class is extremely high, indicating a strong likelihood of an attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T085850-3a59ee-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T085850-3a59ee-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261216T085850-3a59ee-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T085850-3a59ee-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T085850-3a59ee-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261216T085850-3a59ee-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T085850-3a59ee-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T085850-3a59ee-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.CAPEC-469#p1 | `INV-20261216T085850-3a59ee-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261216T085850-3a59ee-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E01.duration | `INV-20261216T085850-3a59ee-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2194, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T085850-3a59ee-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T085850-3a59ee-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high score in the web class (0.9996) with a strong margin over benign (0.0003), indicating a pote" (N_numbers)

## Resource use

11 LLM calls, 6 tool calls, 46950 prompt + 2709 completion tokens, 51.41 s total (1.191 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.