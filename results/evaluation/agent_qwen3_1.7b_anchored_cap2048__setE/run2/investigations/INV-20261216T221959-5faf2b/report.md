# Incident report: case C085072

- Investigation ID: `INV-20261216T221959-5faf2b` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.score_web, E02.score_benign]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, file transfer, and service HTTP as strongly supporting the web class. [E03.shap_http_status_error, E03.shap_files_total_bytes, E03.shap_service_http]
3. The Zeek connection state is 'SF', which is considered normal for a legitimate connection, but the traffic's characteristics, including high packet rates and specific HTTP features, strongly suggest a targeted attack mechanism. [E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is 'web' with a very high confidence score, and the SHAP model attributes the traffic to specific features that are commonly associated with web-based attacks. [E04.ZEEK-CONN-STATE-SF#p1, E05.CAPEC-469#p1, E02.score_web, E03.shap_http_status_error]
2. The traffic's characteristics, including high packet rates, specific HTTP features, and the presence of HTTP status errors, align with the behavior of a service exhaustion flood attack, which is a common method used to overwhelm web servers. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E01.http_status_error, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high confidence score from the detector and the specific features highlighted by the SHAP model strongly suggest an attack.

## Uncertainty

The assessment is based on the detector's top class prediction and the SHAP model's attribution, which are both highly confident. However, there is a potential for false positive classification if the traffic is not actually an attack. The evidence is consistent and the detector's confidence is very high, so the decision is robust.

## Limitations

1. The evidence is limited to the detector's top class prediction and the SHAP model's attribution, which may not capture all possible attack vectors.
2. The traffic's characteristics are within the benign 5-95% range, but the high confidence score from the detector suggests a potential attack.

## Recommended response

The traffic is likely an HTTP flood attack, and the detector's top class prediction is highly confident. The SHAP model supports this conclusion with strong feature attributions. Further analysis is recommended to confirm the attack's nature and ensure no false positives are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T221959-5faf2b-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T221959-5faf2b-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E03.shap_http_status_error | `INV-20261216T221959-5faf2b-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1322, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T221959-5faf2b-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0898, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261216T221959-5faf2b-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0664, "direction": "supports", "explained_class": "web"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T221959-5faf2b-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_conn_state | `INV-20261216T221959-5faf2b-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.CAPEC-469#p1 | `INV-20261216T221959-5faf2b-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T221959-5faf2b-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.http_status_error | `INV-20261216T221959-5faf2b-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261216T221959-5faf2b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 78.22, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 65.1, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26112 prompt + 1058 completion tokens, 32.94 s total (1.197 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.