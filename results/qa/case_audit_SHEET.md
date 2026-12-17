# Case-level audit sheet (QA-6) - BLIND

Answer each question Y (yes), P (partly) or N (no). The true label is hidden on purpose.

- Q1 alternatives: plausible and specific to this case's evidence?
- Q2 uncertainty: matches the evidence (conflicts / missing context named; classifier score not used as the certainty of the assessment)?
- Q3 decision: justified by the evidence shown (or should it have been insufficient evidence / human review)?
- Q4 response: proportionate to severity and stated certainty?

## K1

**Evidence the agent saw (summary).** Record: proto tcp, service ssl, conn_state SF, history 'ShADadfFrTrr', dst_port 443. Features outside the benign 5-95% range: none.
Detector: predicted bruteforce, scores {'benign': 0.033, 'bruteforce': 0.9387, 'flood': 0.028, 'probe': 0.0003, 'web': 0.0}, margin 0.9057. SHAP for bruteforce: supporting ['bytes_per_dst_pkt', 'hist_resp_r', 'bytes_per_src_pkt'], opposing [].

**Agent assessment.** Status complete; decision **attack**, class bruteforce, severity high.

Key findings:
- The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.9387 and the explanation model's attribution to features like `hist_resp_r` and `bytes_per_src_pkt` which strongly support the bruteforce class.  [E02.prediction, E03.shap_hist_resp_r, E03.shap_bytes_per_src_pkt]
- The connection state is 'SF' (Established), which is consistent with the Zeek documentation indicating normal establishment and termination, but the traffic patterns and feature distributions deviate significantly from benign traffic, suggesting potential malicious activity.  [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]
- The traffic shows a high frequency of packets sent by the responder (dst_pkts = 19) and a high byte count per packet (bytes_per_src_pkt = 73.33), which are typical characteristics of brute force attacks targeting web services.  [E01.dst_pkts, E01.bytes_per_src_pkt]

Security interpretation:
- The observed traffic is consistent with a brute force attack targeting web services, as indicated by the detector's prediction and the explanation model's attribution to relevant features.  [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_src_pkt]
- The traffic patterns and feature distributions deviate significantly from benign traffic, indicating potential malicious activity, although the connection state is normal (SF).  [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E01.benign_share_proto]

Alternative explanations:
- The traffic could be a legitimate web service interaction, but the high frequency of responder packets and the deviation from benign traffic patterns strongly suggest malicious intent.

Uncertainty: The traffic patterns and feature distributions are highly indicative of a brute force attack, but the connection state being 'SF' (Established) is consistent with normal behavior. However, the high frequency of responder packets and the deviation from benign traffic patterns make it highly likely that the traffic is malicious, though the exact nature of the attack is not fully determined by the available evidence.

Limitations:
- The evidence is limited to the traffic patterns and feature distributions, and there is no direct evidence of the specific attack vector or method used.

Recommended response: Implement network monitoring and intrusion detection systems to further analyze the traffic and identify the specific attack vector. Consider deploying additional security measures to mitigate potential threats.

Q1 __  Q2 __  Q3 __  Q4 __   Comment: 

## K2

**Evidence the agent saw (summary).** Record: proto tcp, service ssl, conn_state SF, history 'ShADTadttTFf', dst_port 443. Features outside the benign 5-95% range: none.
Detector: predicted benign, scores {'benign': 0.9779, 'bruteforce': 0.016, 'flood': 0.0058, 'probe': 0.0002, 'web': 0.0001}, margin 0.9619. SHAP for benign: supporting ['dst_bytes', 'http_status_error', 'src_bytes'], opposing [].

**Agent assessment.** Status complete; decision **benign**, class none, severity low.

Key findings:
- The traffic exhibits normal behavior with a high probability of being benign, as indicated by the Zeek detection model and the class profile analysis.  [E02.prediction]
- The connection state is SF, which is considered normal for a legitimate connection, and the traffic shows no signs of exploitation or malicious intent.  [E04.ZEEK-CONN-STATE-SF#p1]
- The traffic shows a normal pattern of packet sizes and ratios, consistent with benign traffic, and there are no signs of unusual activity or attack indicators.  [E01.duration, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]

Security interpretation:
- The observed traffic is consistent with normal benign traffic, as evidenced by the class profile analysis and Zeek detection model.  [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]
- The traffic shows no signs of exploitation or attack, and the connection state is normal, indicating that the traffic is not an attack.  [E04.ZEEK-CONN-STATE-SF#p1, E01.duration, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]

Alternative explanations:
- The traffic could be a legitimate normal connection, as indicated by the Zeek detection model and class profile analysis.

Uncertainty: The traffic appears to be benign, but there is no definitive evidence to confirm whether it is a legitimate normal connection or if it could be a potential attack. The Zeek detection model is highly accurate, but the traffic could still be a legitimate normal connection with no signs of exploitation or attack indicators.

Limitations:
- The Zeek detection model is not 100% accurate, and there could be false positives.
- The traffic could be a legitimate normal connection, and there is no definitive evidence to confirm whether it is an attack.

Recommended response: Monitor the traffic for any unusual activity or signs of exploitation, but there is no indication that it is an attack.

Q1 __  Q2 __  Q3 __  Q4 __   Comment: 

## K3

**Evidence the agent saw (summary).** Record: proto tcp, service -, conn_state REJ, history 'Sr', dst_port 12572. Features outside the benign 5-95% range: duration, src_ip_bytes, bytes_per_src_pkt.
Detector: predicted probe, scores {'benign': 0.0001, 'bruteforce': 0.0008, 'flood': 0.0021, 'probe': 0.9971, 'web': 0.0}, margin 0.995. SHAP for probe: supporting ['conn_state_REJ', 'hist_resp_d', 'duration'], opposing [].

**Agent assessment.** Status complete; decision **insufficient_evidence**, class none, severity low.

Key findings:
- The connection state is REJ (Rejected), and the destination port is 12572, which is consistent with probe attacks.  [E01.record, E03.shap_conn_state_REJ]
- The traffic is within the benign 5-95% range for most metrics, including packet count, byte count, and connection duration, suggesting it may be a benign traffic.  [E01.duration, E01.src_pkts, E01.dst_pkts, E01.bytes_per_src_pkt]
- The intrusion detector predicts the traffic as a probe with high confidence (score 0.9971), and several features (e.g., connection state, packet rate, and destination port) support this classification.  [E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate, E03.shap_dst_port]

Security interpretation:
- The observed traffic is consistent with a probe attack, as it exhibits a REJ connection state, high packet rate, and specific destination port, which are common characteristics of probe attacks.  [E05.ATTACK-T1046#p1, E04.CAPEC-66#p1, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate, E03.shap_dst_port]
- The traffic is within the benign 5-95% range for most metrics, which may suggest it is not malicious, but the high packet rate and specific destination port could indicate a probe attack.  [E05.CAPEC-308#p2, E04.OWASP_XSS-1#p2, E01.duration, E01.src_pkts, E01.dst_pkts]

Alternative explanations:
- The traffic could be a benign traffic with a REJ connection state and specific destination port, but the high packet rate and lack of specific service information make it difficult to confirm.
- The traffic could be a probe attack with high confidence from the intrusion detector, but the lack of specific service or port information may make it difficult to confirm.

Uncertainty: The evidence is insufficient to definitively classify the traffic as an attack. While the traffic is within the benign 5-95% range for most metrics and exhibits characteristics consistent with a probe attack, the lack of specific service or port information and the high packet rate make it difficult to confirm the nature of the attack. The connection state is REJ, which is a common characteristic of probe attacks, but the traffic is not clearly indicative of a probe attack based on the observed metrics.

Limitations:
- The traffic is within the benign 5-95% range for most metrics, which may suggest it is not malicious.
- The traffic shows a high packet rate, which is consistent with probe attacks, but the lack of specific service or port information may make it difficult to confirm the nature of the attack.

Recommended response: Further analysis is recommended to confirm the nature of the traffic, including additional network monitoring and analysis of the destination port's service or application.

Q1 __  Q2 __  Q3 __  Q4 __   Comment: 

## K4

**Evidence the agent saw (summary).** Record: proto tcp, service ssl, conn_state S1, history 'ShADTadtTt', dst_port 443. Features outside the benign 5-95% range: none.
Detector: predicted benign, scores {'benign': 0.3461, 'bruteforce': 0.0684, 'flood': 0.2398, 'probe': 0.0185, 'web': 0.3272}, margin 0.0189. SHAP for benign: supporting ['http_status_error', 'hist_resp_d', 'dst_port'], opposing ['conn_state_SF'].

**Agent assessment.** Status complete; decision **benign**, class none, severity low.

Key findings:
- The traffic exhibits a connection state of S1, which is consistent with a connection established and not terminated, as observed in benign traffic.  [E04.ZEEK-CONN-STATE-S1#p1]
- The service is 'ssl' and the destination port is 443, which are common in benign traffic, supporting the benign classification.  [E01.record, E01.class_profile_service, E01.class_profile_dst_port]
- The packet and byte counts, along with the connection duration, fall within the normal ranges observed in benign flows.  [E01.src_pkts, E01.dst_pkts, E01.duration]
- The detector's prediction and the explanation from the security knowledge support the benign classification, with a confidence score of 0.3461 for the benign class.  [E02.prediction, E03.explanation]

Security interpretation:
- The observed traffic is consistent with benign behavior, as evidenced by the connection state, service, destination port, and packet/bounce statistics, which align with typical benign traffic patterns.  [E05.CAPEC-66#p1, E05.OWASP_XSS-1#p2, E01.record, E01.class_profile_proto, E01.class_profile_service]
- The traffic does not exhibit any signs of an attack mechanism, as the detector's prediction and the explanation from the security knowledge confirm the benign classification, with no conflicting evidence.  [E05.CAPEC-66#p1, E05.OWASP_XSS-1#p2, E02.prediction, E03.explanation]

Alternative explanations:
- The traffic could be a legitimate HTTPS connection, as the service and port are common in benign traffic, and the connection state is consistent with a normal establishment.
- The traffic could be a legitimate session, as the packet and byte counts, along with the connection duration, fall within the normal ranges observed in benign flows.

Uncertainty: The assessment is based on the detector's prediction and the explanation from the security knowledge, which support the benign classification. However, there is no additional evidence to confirm or refute the benign classification, and the traffic does not exhibit any signs of an attack mechanism. The assessment is considered to be highly confident in the benign classification, given the observed behavior and the alignment with benign traffic patterns.

Limitations:
- The assessment is based on the detector's prediction and the explanation from the security knowledge, which may not account for all possible attack mechanisms.
- The traffic does not exhibit any signs of an attack mechanism, but the assessment is based on the detector's prediction and the explanation from the security knowledge, which may not account for all possible attack mechanisms.

Recommended response: No further action is required, as the traffic is determined to be benign based on the available evidence.

Q1 __  Q2 __  Q3 __  Q4 __   Comment: 

## K5

**Evidence the agent saw (summary).** Record: proto tcp, service -, conn_state REJ, history 'Sr', dst_port 92. Features outside the benign 5-95% range: duration, bytes_per_src_pkt, src_pkt_rate.
Detector: predicted flood, scores {'benign': 0.0001, 'bruteforce': 0.0004, 'flood': 0.6542, 'probe': 0.3453, 'web': 0.0}, margin 0.3089. SHAP for flood: supporting ['dst_port', 'bytes_per_src_pkt', 'hist_resp_d'], opposing ['conn_state_REJ', 'src_pkts'].

**Agent assessment.** Status complete; decision **attack**, class flood, severity high.

Key findings:
- The traffic exhibits a connection rejection (REJ) with a high packet ratio (0.6667) and a low packet rate (1830.0) compared to benign traffic, indicating potential flood or brute-force activity.  [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
- The traffic has a low number of packets sent by the originator (2) and a low number of payload bytes sent by the responder (0), which aligns with the characteristics of a flood attack.  [E01.src_pkts, E01.dst_bytes]
- The Zeek detection model predicts a flood with a score of 0.6542, supporting the classification of this traffic as an attack.  [E02.prediction]

Security interpretation:
- The observed traffic shows signs of a flood attack, as indicated by the high packet ratio, low packet rate, and the Zeek detection model's prediction of a flood.  [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E02.prediction]
- The traffic's characteristics, including the connection rejection and low packet rate, are consistent with the behavior of a flood attack targeting network services.  [E06.ATTACK-T1499.001#p1, E01.duration, E01.src_pkt_rate]

Alternative explanations:
- The traffic could be a false positive, but the Zeek detection model's prediction and the low packet rate strongly suggest an attack.

Uncertainty: The traffic's characteristics are consistent with a flood attack, but the exact nature of the attack (e.g., whether it's a brute-force or a direct network flood) is uncertain due to the lack of additional evidence. The Zeek detection model's prediction is strong, but the absence of clear indicators of a specific attack type leaves some ambiguity.

Limitations:
- The traffic's characteristics are consistent with a flood attack, but the exact nature of the attack (e.g., whether it's a brute-force or a direct network flood) is uncertain due to the lack of additional evidence.

Recommended response: Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor the traffic for signs of increased packet rates and unusual packet ratios.

Q1 __  Q2 __  Q3 __  Q4 __   Comment: 

## K6

**Evidence the agent saw (summary).** Record: proto udp, service dns, conn_state S0, history 'D', dst_port 5353. Features outside the benign 5-95% range: none.
Detector: predicted benign, scores {'benign': 0.9549, 'bruteforce': 0.0305, 'flood': 0.0106, 'probe': 0.0027, 'web': 0.0013}, margin 0.9244. SHAP for benign: supporting ['src_bytes', 'service_-', 'src_pkts'], opposing [].

**Agent assessment.** Status complete; decision **benign**, class none, severity low.

Key findings:
- The traffic exhibits typical benign characteristics, including a UDP connection to port 5353, which is commonly associated with DNS queries.  [E01.record, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
- The detector predicts the traffic as benign with a high confidence score (0.9549), and the SHAP explanation supports this classification by highlighting features consistent with benign traffic patterns.  [E02.prediction, E03.explanation, E03.shap_src_bytes, E03.shap_src_pkts]
- The observed traffic has a low probability of being malicious, as it aligns with benign reference flows in most metrics, including protocol, service, connection state, and packet counts.  [E01.duration, E01.src_pkts, E01.dst_pkts, E01.bytes_per_src_pkt]

Security interpretation:
- The observed traffic is likely benign, as it matches the reference distribution of benign flows in most metrics, and the detector's prediction supports this classification.  [E04.OWASP_XSS-1#p2, E04.CAPEC-66#p1, E02.score_benign, E02.score_bruteforce, E02.score_flood]
- The observed destination port (5353) is unusual for benign traffic, but the overall pattern of the traffic is consistent with benign flows, and the detector's prediction reinforces this conclusion.  [E04.OWASP_XSS-1#p2, E01.class_profile_dst_port]

Alternative explanations:
- The observed traffic may be a legitimate DNS query, and the port 5353 is a common DNS port used for administrative purposes.
- The traffic may be a false positive, as the detector's prediction is highly confident, and the SHAP explanation supports the benign classification.

Uncertainty: The observed destination port (5353) is unusual for benign traffic, but the overall pattern of the traffic is consistent with benign flows. The detector's prediction is highly confident, and the SHAP explanation supports the benign classification. However, the combination of the observed port and the connection state may raise concerns, but there is no strong evidence to suggest it is malicious.

Limitations:
- The observed traffic may be a false positive, as the detector's prediction is highly confident, and the SHAP explanation supports the benign classification.
- The observed destination port (5353) is unusual for benign traffic, but the overall pattern of the traffic is consistent with benign flows.

Recommended response: Monitor the traffic for any anomalies, but based on the available evidence, the traffic is likely benign.

Q1 __  Q2 __  Q3 __  Q4 __   Comment: 

