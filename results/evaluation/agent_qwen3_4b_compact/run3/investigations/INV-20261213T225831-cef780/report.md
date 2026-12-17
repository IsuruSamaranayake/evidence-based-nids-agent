# Incident report: case C041792

- Investigation ID: `INV-20261213T225831-cef780` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce with score 0.4845 (E02.score_bruteforce), but the traffic is UDP with 2 packets each direction (E01.src_pkts, E01.dst_pkts) and connection state SF (E01.conn_state). [E02.score_bruteforce, E01.src_pkts, E01.dst_pkts, E01.record]
2. All traffic metrics (duration, bytes, packet rates) fall within benign 5-95% percentiles (E01.duration, E01.src_bytes, E01.src_pkt_rate). [E01.duration, E01.src_bytes, E01.src_pkt_rate]

## Security interpretation

1. The behavior aligns with benign flows (connection state SF, UDP service) and contradicts bruteforce (requires server responses and iterative attempts), as per MITRE T1110.001 (E04.ATTACK-T1110.001#p1) and Zeek connection state SF documentation (E05.ZEEK-CONN-STATE-SF#p1). [E04.ATTACK-T1110.001#p1, E05.ZEEK-CONN-STATE-SF#p1, E01.record]

## Alternative explanations

1. The low model score (0.4845) and absence of HTTP errors (E01.http_status_error) suggest the detector may be misclassifying normal UDP traffic (e.g., STUN) as bruteforce.

## Uncertainty

The detector's score (0.4845) is close to benign (0.4537), and the traffic lacks server interactions typical of brute force. Evidence contradicts attack behavior, but human review is needed to confirm if this is a legitimate UDP service (e.g., STUN) or a false positive. Confidence: 80% (high certainty on traffic being benign, low on attack classification).

## Limitations

1. The model's score is below 0.6, and SHAP contributions are small (e.g., 0.0342 for hist_resp_d).
2. UDP traffic without service or HTTP indicators may not be classified correctly by the detector.

## Recommended response

Human review to determine if this is a legitimate UDP service (e.g., STUN) or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T225831-cef780-T02` | prediction | {"class": "bruteforce", "score": 0.4845} |
| E01.src_pkts | `INV-20261213T225831-cef780-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T225831-cef780-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261213T225831-cef780-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.duration | `INV-20261213T225831-cef780-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.03535, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 25.1, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261213T225831-cef780-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261213T225831-cef780-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 55.02, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 62.8, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110.001#p1 | `INV-20261213T225831-cef780-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T225831-cef780-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19268 prompt + 3711 completion tokens, 77.04 s total (0.455 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.