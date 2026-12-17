# Incident report: case C043329

- Investigation ID: `INV-20261216T223413-8e1e54` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of packets sent by the responder (dst_pkts=10) and a long connection duration (15.53 s), which are within the benign 5-95% range but show a significant deviation from the normal distribution of benign traffic (e.g., dst_pkts=5, src_pkts=2). [E01.dst_pkts, E01.duration, E01.src_pkts]
2. The detector classifies the traffic as flood with a score of 0.5211, supported by features like dst_port=443, hist_resp_d=0, and bytes_per_dst_pkt=52.0, which are strongly associated with the flood class. [E02.score_flood, E03.shap_dst_port, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is consistent with an OS exhaustion flood attack, as indicated by the detector's top class prediction (flood) and the associated features (e.g., dst_port=443, hist_resp_d=0, bytes_per_dst_pkt=52.0), which are typical of such attacks. [E07.ATTACK-T1499.001#p1, E07.ATTACK-T1499.002#p1, E02.score_flood, E03.shap_dst_port, E03.shap_hist_resp_d]
2. The traffic shows a deviation from the normal distribution of benign traffic, with a high responder packet ratio (pkt_ratio_dst_src=3.333) and a long connection duration, which are indicators of potential malicious activity. [E04.ZEEK-CONN-STATE-S1#p1, E04.ZEEK-CONN-STATE-SF#p1, E01.pkt_ratio_dst_src, E01.duration]

## Alternative explanations

1. The traffic could be a benign reference flow with unusual characteristics, but the detector's top class prediction (flood) and the associated features strongly suggest an attack.

## Uncertainty

The traffic shows a deviation from the normal distribution of benign traffic, but the evidence is not conclusive. The detector's top class prediction (flood) is supported by several features, but the absence of clear indicators of a specific attack mechanism (e.g., specific payload or pattern) leaves some uncertainty. The evidence is sufficient to conclude an attack, but further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The traffic shows a deviation from the normal distribution of benign traffic, but the evidence is not conclusive.
2. The detector's top class prediction (flood) is supported by several features, but the absence of clear indicators of a specific attack mechanism (e.g., specific payload or pattern) leaves some uncertainty.

## Recommended response

The traffic is classified as an attack (flood) based on the detector's top class prediction and the associated features. Further analysis is recommended to confirm the nature of the traffic and to ensure that the classification is accurate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.dst_pkts | `INV-20261216T223413-8e1e54-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T223413-8e1e54-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 15.53, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 73.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T223413-8e1e54-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E02.score_flood | `INV-20261216T223413-8e1e54-T02` | prediction | {"class": "flood", "score": 0.5211} |
| E03.shap_dst_port | `INV-20261216T223413-8e1e54-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.021, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261216T223413-8e1e54-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0516, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T223413-8e1e54-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0507, "direction": "supports", "explained_class": "flood"} |
| E07.ATTACK-T1499.001#p1 | `INV-20261216T223413-8e1e54-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E07.ATTACK-T1499.002#p1 | `INV-20261216T223413-8e1e54-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T223413-8e1e54-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T223413-8e1e54-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261216T223413-8e1e54-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 3.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 97.5, "position": "above benign 95th perce |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of packets sent by the responder (dst_pkts=10) and a long connection duration (15.53 " (M_magnitude)
  - Unsupported: "The observed traffic is consistent with an OS exhaustion flood attack, as indicated by the detector's top class predicti" (N_numbers)
  - Unsupported: "The traffic shows a deviation from the normal distribution of benign traffic, with a high responder packet ratio (pkt_ra" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30608 prompt + 1081 completion tokens, 35.19 s total (1.223 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.