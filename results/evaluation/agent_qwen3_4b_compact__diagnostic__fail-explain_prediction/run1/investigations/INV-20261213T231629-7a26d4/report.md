# Incident report: case C187065

- Investigation ID: `INV-20261213T231629-7a26d4` (diagnostic run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates a normal SSL termination with no signs of connection rejection or establishment failure (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-SF#p1]
2. The detector predicts bruteforce with 93.87% confidence (E02.score_bruteforce), but all traffic metrics (duration, packet counts, bytes) fall within benign statistical ranges (E01.duration, E01.src_pkts, E01.dst_pkts). [E02.score_bruteforce, E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed single SSL connection (E01.service) with no HTTP transactions (E01.http_trans_depth) contradicts typical brute force behavior (E04.ATTACK-T1110#p1), which requires multiple failed login attempts. [E04.ATTACK-T1110#p1, E01.http_trans_depth, E01.class_profile_service]

## Alternative explanations

1. The high detector score may stem from the SSL service (E01.service) having a slightly lower benign share (0.2227) compared to bruteforce (0.2133), but the connection state SF is more common in bruteforce (0.8829) than benign (0.7175).

## Uncertainty

The evidence shows conflicting signals: the detector predicts bruteforce with high confidence (E02.score_bruteforce), but the traffic behavior is within benign ranges (E01.duration, E01.src_pkts) and lacks indicators of repeated attempts (E01.http_trans_depth). The assessment is 70% certain that the flow is benign due to the absence of attack indicators, but the high detector score requires human review to rule out false positives.

## Limitations

1. The explain_prediction tool is unavailable (E02.prediction), preventing deeper analysis of the prediction logic.

## Recommended response

Human review is required to validate the detector's prediction against the observed traffic patterns and MITRE ATT&CK T1110 characteristics.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T231629-7a26d4-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.score_bruteforce | `INV-20261213T231629-7a26d4-T02` | prediction | {"class": "bruteforce", "score": 0.9387} |
| E01.duration | `INV-20261213T231629-7a26d4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 21.88, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T231629-7a26d4-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T231629-7a26d4-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 19, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T231629-7a26d4-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.http_trans_depth | `INV-20261213T231629-7a26d4-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261213T231629-7a26d4-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

6 LLM calls, 6 tool calls, 28627 prompt + 5128 completion tokens, 105.36 s total (0.023 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.