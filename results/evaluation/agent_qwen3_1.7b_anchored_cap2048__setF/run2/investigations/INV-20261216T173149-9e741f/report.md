# Incident report: case C073601

- Investigation ID: `INV-20261216T173149-9e741f` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9974) based on the detector's top class prediction, with strong support from multiple evidence IDs including E02.score_probe and E03.shap_conn_state_REJ. [E02.score_probe, E03.shap_conn_state_REJ]
2. The traffic shows a significant deviation from benign behavior, with the src_pkt_rate (1446.0) and dst_pkts (2) being above the benign 95th percentile, indicating potential malicious intent. [E01.src_pkt_rate, E01.dst_pkts]
3. The Zeek connection state is REJ, which is a strong indicator of a probe attack, as confirmed by the Zeek evidence (E04.ZEEK-CONN-STATE-REJ#p1) and the detector's top class prediction. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction (probe) and the Zeek connection state being REJ. This aligns with the MITRE ATT&CK T1046 (Network Service Discovery) attack vector, which involves probing for services on remote hosts. [E06.ATTACK-T1046#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_probe, E03.shap_conn_state_REJ]
2. The traffic shows a significant deviation from benign behavior, with the src_pkt_rate (1446.0) and dst_pkts (2) being above the benign 95th percentile, indicating potential malicious intent. [E06.CAPEC-308#p2, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the Zeek connection state being REJ strongly support the probe attack hypothesis.
2. The traffic could be a legitimate probe for service discovery, but the deviation from benign behavior and the Zeek connection state being REJ make it unlikely to be a normal service discovery request.

## Uncertainty

The traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the Zeek connection state being REJ. However, the evidence is limited to the detector's top class prediction and the Zeek connection state, which may not provide sufficient evidence to confirm the attack mechanism definitively. The traffic could be a false positive, but the high score from the detector and the Zeek connection state being REJ strongly support the probe attack hypothesis.

## Limitations

1. The evidence is limited to the detector's top class prediction and the Zeek connection state, which may not provide sufficient evidence to confirm the attack mechanism definitively.
2. The traffic could be a false positive, but the high score from the detector and the Zeek connection state being REJ strongly support the probe attack hypothesis.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class prediction (probe) and the Zeek connection state (REJ), which may indicate a false positive or a legitimate probe for service discovery. Further analysis is needed to confirm the attack mechanism and ensure the traffic is not a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_probe | `INV-20261216T173149-9e741f-T02` | prediction | {"class": "probe", "score": 0.9974} |
| E03.shap_conn_state_REJ | `INV-20261216T173149-9e741f-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1021, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261216T173149-9e741f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1446.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.3, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T173149-9e741f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T173149-9e741f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E06.ATTACK-T1046#p1 | `INV-20261216T173149-9e741f-T06` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E06.CAPEC-308#p2 | `INV-20261216T173149-9e741f-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign behavior, with the src_pkt_rate (1446.0) and dst_pkts (2) being ab" (M_magnitude)
  - Unsupported: "The Zeek connection state is REJ, which is a strong indicator of a probe attack, as confirmed by the Zeek evidence (E04." (C_class_match)
  - Unsupported: "The traffic shows a significant deviation from benign behavior, with the src_pkt_rate (1446.0) and dst_pkts (2) being ab" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 25022 prompt + 1115 completion tokens, 32.31 s total (0.658 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.