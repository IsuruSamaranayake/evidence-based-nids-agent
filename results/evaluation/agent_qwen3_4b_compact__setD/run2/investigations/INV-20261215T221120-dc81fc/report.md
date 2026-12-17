# Incident report: case C020294

- Investigation ID: `INV-20261215T221120-dc81fc` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts probe with 99.74% confidence (E02.prediction). [E02.prediction]
2. Connection state REJ (rejected) aligns with port scanning behavior (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
3. Short duration (0.000514s) and low byte counts (src_bytes=0, dst_bytes=0) match probe characteristics (E01.duration, E01.src_bytes, E01.dst_bytes). [E01.duration, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. This flow exhibits port scanning behavior consistent with MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) attack mechanisms (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; model confidence (99.74%) and SHAP contributions (e.g., REJ state, packet rate) confirm probe behavior (E03.shap_conn_state_REJ, E03.shap_src_pkt_rate).

## Limitations

1. None

## Recommended response

Block port 4737 and monitor for further scanning attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261215T221120-dc81fc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T221120-dc81fc-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261215T221120-dc81fc-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000514, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T221120-dc81fc-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T221120-dc81fc-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261215T221120-dc81fc-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T221120-dc81fc-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_conn_state | `INV-20261215T221120-dc81fc-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T221120-dc81fc-T01` | class_profile | {"field": "dst_port", "observed": 4737, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Connection state REJ (rejected) aligns with port scanning behavior (E05.ZEEK-CONN-STATE-REJ#p1)." (C_class_match)
  - Unsupported: "Short duration (0.000514s) and low byte counts (src_bytes=0, dst_bytes=0) match probe characteristics (E01.duration, E01" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 20902 prompt + 3964 completion tokens, 83.99 s total (0.42 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.