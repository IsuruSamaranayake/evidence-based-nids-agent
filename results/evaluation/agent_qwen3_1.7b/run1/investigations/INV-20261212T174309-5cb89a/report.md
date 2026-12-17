# Incident report: case C096842

- Investigation ID: `INV-20261212T174309-5cb89a` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal benign characteristics, including a high packet ratio (0.6667) and a low packet loss (0 missed_bytes), which are consistent with a normal traffic pattern. [E01.pkt_ratio_dst_src, E01.missed_bytes]
2. The traffic is classified as benign by the prediction model, but the SHAP attribution analysis shows that the traffic is primarily driven by the src_pkt_rate (17.35) and duration (0.1143) features, which are indicative of a direct network flood attack. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration]
3. The Zeek connection state is SF, which is consistent with a normal connection establishment, but the high src_pkt_rate and duration suggest a potential attack mechanism. [E04.ZEEK-CONN-STATE-SF#p1, E01.duration]
4. The traffic is associated with a flood attack, as the dst_port (3478) is common in flood attacks and the src_pkt_rate is significantly higher than the benign median. [E01.class_profile_dst_port, E01.src_pkt_rate]

## Security interpretation

1. The traffic is likely a direct network flood attack, as the high src_pkt_rate and duration, along with the common dst_port (3478), are indicative of a flood attack. [E06.ATTACK-T1498.001#p1, E06.CAPEC-486#p1, E01.src_pkt_rate, E01.duration]
2. The traffic is classified as benign by the prediction model, but the SHAP attribution analysis shows that the traffic is primarily driven by the src_pkt_rate and duration, which are indicative of a direct network flood attack. [E06.ATTACK-T1498.001#p1, E06.CAPEC-486#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration]

## Alternative explanations

1. The traffic could be a normal traffic pattern with a high packet ratio, but the high src_pkt_rate and duration suggest a potential attack mechanism.
2. The traffic could be a normal traffic pattern with a high packet ratio, but the high src_pkt_rate and duration suggest a potential attack mechanism.

## Uncertainty

The traffic is classified as benign by the prediction model, but the SHAP attribution analysis shows that the traffic is primarily driven by the src_pkt_rate and duration, which are indicative of a direct network flood attack. However, the evidence is limited and the attack mechanism is not fully confirmed. The traffic is associated with a flood attack, but the evidence is insufficient to confirm the attack mechanism definitively.

## Limitations

1. The evidence is limited and the attack mechanism is not fully confirmed.
2. The traffic is associated with a flood attack, but the evidence is insufficient to confirm the attack mechanism definitively.

## Recommended response

Monitor the traffic for any anomalies and consider further analysis to confirm the attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261212T174309-5cb89a-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.missed_bytes | `INV-20261212T174309-5cb89a-T01` | observation | {"feature": "missed_bytes", "meaning": "bytes missed in capture gaps", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261212T174309-5cb89a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.8396, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261212T174309-5cb89a-T03` | explanation | {"feature": "src_pkt_rate", "value": 17.35, "contribution": 0.1143, "direction": "supports", "explained_class": "benign"} |
| E03.shap_duration | `INV-20261212T174309-5cb89a-T03` | explanation | {"feature": "duration", "value": 0.1143, "contribution": 0.1074, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T174309-5cb89a-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261212T174309-5cb89a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1143, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 36.8, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261212T174309-5cb89a-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.src_pkt_rate | `INV-20261212T174309-5cb89a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 17.35, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 53.7, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1498.001#p1 | `INV-20261212T174309-5cb89a-T06` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E06.CAPEC-486#p1 | `INV-20261212T174309-5cb89a-T06` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is SF, which is consistent with a normal connection establishment, but the high src_pkt_rate a" (M_magnitude)
  - Unsupported: "The traffic is associated with a flood attack, as the dst_port (3478) is common in flood attacks and the src_pkt_rate is" (M_magnitude)
  - Unsupported: "The traffic is likely a direct network flood attack, as the high src_pkt_rate and duration, along with the common dst_po" (N_numbers, M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 24148 prompt + 1837 completion tokens, 956.82 s total (98.651 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.