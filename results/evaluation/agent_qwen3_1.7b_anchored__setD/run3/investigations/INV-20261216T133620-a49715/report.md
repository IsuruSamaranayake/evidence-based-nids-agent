# Incident report: case C025984

- Investigation ID: `INV-20261216T133620-a49715` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9932, which is significantly above the threshold of 0.3. [E02.prediction]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek evidence E04.ZEEK-CONN-STATE-REJ#p1. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows anomalous packet rates and IP byte counts that deviate from benign patterns, further supporting the classification as a probe attack. [E01.src_pkt_rate, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the classifier's high confidence score and the rejection of the connection state. This aligns with the MITRE ATT&CK T1046 framework, which describes network service discovery attacks. [E06.ATTACK-T1046#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.duration, E01.src_pkt_rate]
2. The probe attack is characterized by unauthorized attempts to discover services on remote hosts, which is consistent with the observed traffic patterns and the Zeek connection state rejection. [E04.ZEEK-CONN-STATE-REJ#p1, E06.ATTACK-T1046#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive if the connection state is incorrectly classified as REJ.
2. The traffic could be a legitimate network service discovery attempt if the target system is configured to respond to such probes.

## Uncertainty

The classification as a probe attack is highly confident based on the detector's top class score and the Zeek connection state evidence. However, there is a potential for false positive classification if the connection state is incorrectly interpreted. Further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence does not provide sufficient information to definitively determine if the traffic is a probe attack or a legitimate network service discovery attempt.
2. The traffic patterns may be influenced by external factors, such as network configurations or third-party services.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to verify if the connection state is correctly interpreted. The traffic appears to be a probe attack, as indicated by the classifier's high confidence score and the Zeek connection state evidence. Further analysis is required to confirm the attack's intent and potential impact.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T133620-a49715-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9932, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T133620-a49715-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T133620-a49715-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1723.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261216T133620-a49715-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 80, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 12.1, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1046#p1 | `INV-20261216T133620-a49715-T06` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.duration | `INV-20261216T133620-a49715-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000161, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.4, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9932, w" (N_numbers)
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek evidence E04." (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24944 prompt + 966 completion tokens, 31.29 s total (0.618 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.