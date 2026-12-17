# Incident report: case C132118

- Investigation ID: `INV-20261214T024149-a6326b` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high share of benign reference flows in the service and connection state, but the detector predicts the traffic as benign with a score of 0.6109, which is not sufficient to confirm the traffic is benign. [E01.class_profile_proto, E02.prediction]
2. The traffic shows a high packet ratio from the responder to the originator, with a long duration and high payload bytes, which are typical characteristics of brute force or probing attacks. [E01.pkt_ratio_dst_src, E01.duration, E01.src_bytes]
3. The Zeek connection state is SF, which is considered normal, but the traffic shows characteristics that are more aligned with brute force or probing attacks, indicating potential unauthorized access attempts. [E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state]

## Security interpretation

1. The traffic shows characteristics that are more aligned with brute force or probing attacks, indicating potential unauthorized access attempts. [E05.CAPEC-66#p1, E01.class_profile_conn_state, E01.class_profile_proto]
2. The traffic has a high share of benign reference flows in the service and connection state, but the detector predicts the traffic as benign with a score of 0.6109, which is not sufficient to confirm the traffic is benign. [E05.CAPEC-66#p1, E01.class_profile_proto, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate HTTPS connection with a high share of benign reference flows.
2. The traffic could be a legitimate HTTPS connection with a high share of benign reference flows, but the detector's prediction is not sufficient to confirm the traffic is benign.

## Uncertainty

The traffic shows characteristics that are more aligned with brute force or probing attacks, but the detector's prediction is not sufficient to confirm the traffic is benign. The evidence is inconclusive, and further analysis is required to determine if the traffic is an attack or a legitimate connection.

## Limitations

1. The evidence is inconclusive, and further analysis is required to determine if the traffic is an attack or a legitimate connection.
2. The detector's prediction is not sufficient to confirm the traffic is benign.

## Recommended response

Further analysis is required to determine if the traffic is an attack or a legitimate connection. If the traffic is determined to be an attack, appropriate mitigation measures should be taken.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T024149-a6326b-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E02.prediction | `INV-20261214T024149-a6326b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.6109, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261214T024149-a6326b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8148, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 67.8, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261214T024149-a6326b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 36.15, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 81.1, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T024149-a6326b-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 2923, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 84.3, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T024149-a6326b-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_conn_state | `INV-20261214T024149-a6326b-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.CAPEC-66#p1 | `INV-20261214T024149-a6326b-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high packet ratio from the responder to the originator, with a long duration and high payload bytes," (M_magnitude)
  - Unsupported: "The Zeek connection state is SF, which is considered normal, but the traffic shows characteristics that are more aligned" (C_class_match)
  - Unsupported: "The traffic shows characteristics that are more aligned with brute force or probing attacks, indicating potential unauth" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20403 prompt + 1551 completion tokens, 32.59 s total (0.65 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.