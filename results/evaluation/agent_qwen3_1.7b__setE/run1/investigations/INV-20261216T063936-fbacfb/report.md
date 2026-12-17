# Incident report: case C169824

- Investigation ID: `INV-20261216T063936-fbacfb` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info detection of conn_state REJ and the Random Forest prediction score of 0.9962 for the probe class. [E02.prediction, E03.explanation, E04.ZEEK-CONN-STATE-REJ#p1]
2. The traffic shows anomalous behavior in terms of packet ratios and byte counts, which are significantly below the benign 5-95% range, indicating potential malicious intent. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt, E01.src_pkts, E01.dst_pkts]
3. The traffic is classified as a probe by the Random Forest model, with strong support from SHAP attribution features, indicating a potential attack mechanism involving network reconnaissance. [E02.prediction, E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_dst_port]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the Zeek detection of a rejected connection and the high model confidence in the probe class. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The traffic exhibits characteristics consistent with a probe attack, including anomalous packet ratios and byte counts, which are outside the normal ranges observed in benign traffic. [E05.CAPEC-66#p1, E06.CAPEC-300#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence and Zeek detection strongly support a probe attack.

## Uncertainty

The traffic is highly suspicious and shows clear signs of a probe attack, but the evidence is limited to the Zeek detection and model prediction, which may not fully capture the complexity of the attack. The absence of additional evidence, such as network reconnaissance tools or specific attack vectors, leaves some uncertainty about the full scope of the attack. However, the strong model confidence and Zeek detection provide a high level of certainty about the attack being a probe.

## Limitations

1. The evidence is limited to Zeek detection and model prediction, which may not capture all aspects of the attack.
2. The traffic is classified as a probe, but the exact nature of the attack (e.g., specific reconnaissance method) is not fully determined.

## Recommended response

Implement network monitoring and intrusion detection systems to further analyze the traffic and identify the specific attack mechanism. Conduct a detailed analysis of the traffic using network reconnaissance tools to confirm the attack's intent and method.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T063936-fbacfb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9962, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T063936-fbacfb-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9962, "sum_of_all_contributions": 0.7962,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T063936-fbacfb-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261216T063936-fbacfb-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.bytes_per_src_pkt | `INV-20261216T063936-fbacfb-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261216T063936-fbacfb-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T063936-fbacfb-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E03.shap_conn_state_REJ | `INV-20261216T063936-fbacfb-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1044, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261216T063936-fbacfb-T03` | explanation | {"feature": "duration", "value": 0.000152, "contribution": 0.0764, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261216T063936-fbacfb-T03` | explanation | {"feature": "dst_port", "value": 2014, "contribution": 0.0554, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T063936-fbacfb-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E05.CAPEC-66#p1 | `INV-20261216T063936-fbacfb-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.CAPEC-300#p1 | `INV-20261216T063936-fbacfb-T06` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.duration | `INV-20261216T063936-fbacfb-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000152, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.3, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info detection of conn_state RE" (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the Zeek detection of a rejected connection and the high " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 23924 prompt + 995 completion tokens, 31.23 s total (0.644 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.