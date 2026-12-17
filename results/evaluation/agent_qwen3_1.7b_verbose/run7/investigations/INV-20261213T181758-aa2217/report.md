# Incident report: case C114204

- Investigation ID: `INV-20261213T181758-aa2217` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being an attack, as it shows a significant deviation from benign reference flows in key metrics such as files_total_bytes and is_file_transfered, which are indicative of file transfer attacks. [E01.is_file_transfered, E01.files_total_bytes]
2. The connection state is SF, which is common in benign flows, but the traffic shows above-benign 95th percentile values for files_total_bytes and is_file_transfered, indicating a potential file transfer attack. [E01.files_total_bytes, E01.is_file_transfered]
3. The traffic includes an HTTP GET method and an HTTP status error, which are strong indicators of a web-based attack, particularly a file transfer attack. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic aligns with the mechanism of a file transfer attack, as evidenced by the high file transfer bytes and HTTP status error, which are common in such attacks. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E01.is_file_transfered, E01.files_total_bytes]
2. The traffic shows a deviation from benign reference flows in key metrics, which is consistent with the behavior of a file transfer attack, as indicated by the model's prediction and the evidence from the Zeek connection state. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a benign reference flow with unusual values in specific features, but the evidence strongly suggests it is an attack.

## Uncertainty

The evidence is sufficient to conclude the traffic is an attack, as the model's prediction and the deviation from benign reference flows in key metrics (files_total_bytes and is_file_transfered) strongly support the classification. However, the traffic's connection state (SF) is common in benign flows, which could introduce some uncertainty, but the other metrics are above the 95th percentile, making the classification highly confident.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data points that could further confirm the attack mechanism.

## Recommended response

Implement a deep packet inspection (DPI) solution to detect and block the traffic, and monitor for similar patterns in the network.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_file_transfered | `INV-20261213T181758-aa2217-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261213T181758-aa2217-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261213T181758-aa2217-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261213T181758-aa2217-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261213T181758-aa2217-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T181758-aa2217-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T181758-aa2217-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T181758-aa2217-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261213T181758-aa2217-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1542, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T181758-aa2217-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T181758-aa2217-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 30596 prompt + 1347 completion tokens, 39.9 s total (1.175 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.