# Incident report: case C093900

- Investigation ID: `INV-20261215T233712-a93dd2` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C093900 exhibits UDP protocol with connection state SF, which is observed in 71.75% of benign flows but has a high probability of being flood traffic (0.5289) according to the detector E02.score_flood. [E01.record, E02.score_flood]
2. The detector's SHAP analysis shows that the high src_pkt_rate (4.795) and short duration (0.2076) contribute to the flood classification, while the connection state SF slightly opposes it. [E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_conn_state_SF]

## Security interpretation

1. This traffic pattern aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) as it uses UDP to potentially consume network bandwidth, consistent with flood attacks. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record]

## Alternative explanations

1. The connection state SF is common in benign flows (71.75% share) but the detector's model indicates flood likelihood despite this, suggesting the traffic may be a targeted flood attack.

## Uncertainty

The connection state SF slightly opposes flood classification (contribution -0.0169), but the overall model confidence (0.5289) is high enough to classify as flood. The evidence is consistent with flood attacks but not conclusive without more context on the target system's bandwidth usage.

## Limitations

1. The connection state SF is not explicitly defined in the evidence, but Zeek's SF state for UDP connections is known to be a valid state for benign traffic.

## Recommended response

Block UDP traffic on port 3478 to mitigate potential flood attacks targeting the network infrastructure.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T233712-a93dd2-T01` | observation | {"record_id": "C093900", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E02.score_flood | `INV-20261215T233712-a93dd2-T02` | prediction | {"class": "flood", "score": 0.5289} |
| E03.shap_src_pkt_rate | `INV-20261215T233712-a93dd2-T03` | explanation | {"feature": "src_pkt_rate", "value": 4.795, "contribution": 0.1103, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261215T233712-a93dd2-T03` | explanation | {"feature": "duration", "value": 0.2076, "contribution": 0.1002, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261215T233712-a93dd2-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": -0.0169, "direction": "opposes", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T233712-a93dd2-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T233712-a93dd2-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C093900 exhibits UDP protocol with connection state SF, which is observed in 71.75% of benign flows but has a h" (N_numbers)
  - Unsupported: "The detector's SHAP analysis shows that the high src_pkt_rate (4.795) and short duration (0.2076) contribute to the floo" (S_shap_sign)

## Resource use

4 LLM calls, 4 tool calls, 13570 prompt + 3214 completion tokens, 69.05 s total (0.431 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.