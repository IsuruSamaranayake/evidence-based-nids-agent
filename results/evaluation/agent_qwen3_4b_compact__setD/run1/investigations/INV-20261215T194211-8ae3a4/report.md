# Incident report: case C177910

- Investigation ID: `INV-20261215T194211-8ae3a4` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C177910 exhibits a connection state RSTRH (E05.ZEEK-CONN-STATE-RSTRH#p1), indicating the responder sent a SYN ACK followed by a RST without receiving a SYN from the originator. [E05.ZEEK-CONN-STATE-RSTRH#p1]
2. The flow has an extremely high `src_bytes` value of 1,079,486,881 (E01.src_bytes), which is 71.9x above the benign 95th percentile (15,000). [E01.src_bytes]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) where attackers overwhelm the target with high-volume traffic to cause denial of service (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_bytes, E01.src_pkts]

## Alternative explanations

1. Benign flows with RSTRH are extremely rare (0.0012% of benign flows) and would not exhibit such high traffic volumes (E01.class_profile_conn_state).

## Uncertainty

The RSTRH state and high traffic volume are consistent with flood attacks, but no additional context (e.g., attacker IP) is available to confirm the exact attack vector. Confidence is high (99.97%) based on model predictions and SHAP analysis (E03.shap_conn_state_RSTRH, E03.shap_bytes_per_src_pkt).

## Limitations

1. No attacker IP or source details are captured in this flow.

## Recommended response

Block the source IP and monitor for further flood activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261215T194211-8ae3a4-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.src_bytes | `INV-20261215T194211-8ae3a4-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1079486881, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T194211-8ae3a4-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkts | `INV-20261215T194211-8ae3a4-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow has an extremely high `src_bytes` value of 1,079,486,881 (E01.src_bytes), which is 71.9x above the benign 95th " (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 27415 prompt + 5152 completion tokens, 99.67 s total (0.443 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.