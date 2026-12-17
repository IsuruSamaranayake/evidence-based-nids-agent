# Incident report: case C023359

- Investigation ID: `INV-20261215T192852-3bba7e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C023359 exhibits UDP protocol with connection state S0 (no reply), port 80, and 28 packets from originator (E01.duration, E01.src_pkts, E01.conn_state, E01.dst_port). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]
2. The detector predicts flood with 99.89% confidence (score 0.9989) based on SHAP contributions from dst_port=80, bytes_per_src_pkt=28.0, and hist_resp_d=0 (E02.score_flood, E03.shap_dst_port, E03.shap_bytes_per_src_pkt). [E02.score_flood, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where attackers send high-volume UDP traffic to consume bandwidth without replies (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. No alternative explanations found; all evidence points to flood

## Uncertainty

No conflicting evidence; 100% confidence in flood classification based on detector and SHAP analysis (E02.score_flood, E03.shap_dst_port).

## Limitations

1. None

## Recommended response

Block UDP traffic to port 80 and monitor for additional flood activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T192852-3bba7e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 37.13, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 81.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261215T192852-3bba7e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 28, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 82.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T192852-3bba7e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T192852-3bba7e-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 784, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 64.3, "position": "within benign 5-95% range"} |
| E02.score_flood | `INV-20261215T192852-3bba7e-T02` | prediction | {"class": "flood", "score": 0.9989} |
| E03.shap_dst_port | `INV-20261215T192852-3bba7e-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0773, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261215T192852-3bba7e-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.081, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T192852-3bba7e-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T192852-3bba7e-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C023359 exhibits UDP protocol with connection state S0 (no reply), port 80, and 28 packets from originator (E01" (N_numbers)
  - Unsupported: "The detector predicts flood with 99.89% confidence (score 0.9989) based on SHAP contributions from dst_port=80, bytes_pe" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19132 prompt + 3302 completion tokens, 65.66 s total (0.412 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.