from validate_v2 import check_claim
obs=lambda f,pos,val=1,mean="": {"kind":"observation","content":{"feature":f,"meaning":mean,"observed":val,"position":pos}}
pred=lambda c: {"kind":"prediction","content":{"predicted_class":c,"predicted_score":0.9}}
shap=lambda f,cls,v=1: {"kind":"explanation","content":{"feature":f,"value":v,"direction":"supports","explained_class":cls}}
psg=lambda pid: {"kind":"passage","content":{"passage_id":pid,"title":pid}}
prof=lambda field,obsv,sh: {"kind":"class_profile","content":{"field":field,"observed":obsv,"share_of_training_flows_by_class":sh}}
W="within benign 5-95% range"; A="above benign 95th percentile"
T=[
 ("D fail: detector claim w/o model evidence","The detector predicts bruteforce with a high score",[obs("src_bytes",W)],{"D_model_evidence","M2_magnitude","O_connection_support"}),
 ("D pass","The detector predicts probe with score 0.99",[pred("probe")],set()),
 ("O fail: passage only","The traffic exhibits characteristics of a UDP flood attack",[psg("CAPEC-486#p1"),psg("ZEEK-CONN-STATE-S0#p1")],{"O_connection_support"}),
 ("O fail: in-range obs","Traffic consistent with a probe attack",[obs("pkt_ratio_dst_src",W)],{"O_connection_support"}),
 ("O pass: prediction","Consistent with a probe attack",[pred("probe")],set()),
 ("O pass: above range obs","high src_pkt_rate indicates flood",[obs("src_pkt_rate",A,22270,"originator packets per second")],set()),
 ("M2 fail: very low via synonyms","The traffic has a very low packet ratio (0.5)",[obs("pkt_ratio_dst_src",W,0.5,"responder/originator packet ratio")],{"M2_magnitude"}),
 ("M2 fail: single ranged obs","high volume of 128 packets",[obs("src_pkts",W,128,"packets sent by originator")],{"M2_magnitude"}),
 ("Z fail: definitions only","The Zeek connection state OTH indicates midstream traffic",[psg("ZEEK-CONN-STATE-OTH#p1")],{"Z_state_observed"}),
 ("Z pass: profile shows state","The connection state is SF, consistent with benign",[{"kind":"benign_comparison","content":{"field":"conn_state","observed":"SF","share_of_benign_reference_flows":0.72}}],set()),
 ("Z pass: shap value 1","conn_state REJ supports probe per SHAP",[shap("conn_state_REJ","probe",1)],set()),
 ("B fail: benign but attack higher","Normal behavior with no signs of attack",[prof("proto","tcp",{"benign":0.55,"bruteforce":0.71,"flood":0.56,"probe":0.87,"web":0.99}),prof("conn_state","SF",{"benign":0.72,"bruteforce":0.88,"flood":0.07,"probe":0.02,"web":0.99}),prof("service","dns",{"benign":0.4,"bruteforce":0.15,"flood":0.03,"probe":0.01,"web":0.01})],{"B_profile_direction"}),
 ("B pass: benign profiles lean benign","Service DNS and port 53 are consistent with benign traffic",[prof("service","dns",{"benign":0.4,"bruteforce":0.15,"flood":0.03,"probe":0.01,"web":0.01}),prof("dst_port",53,{"benign":0.38,"bruteforce":0.13,"flood":0.03,"probe":0.01,"web":0.01})],set()),
 ("B fail: not benign while benign highest","The traffic is not aligned with benign traffic profiles, indicating malicious activity",[prof("conn_state","OTH",{"benign":0.028,"bruteforce":0.02,"flood":0.016,"probe":0.001,"web":0.002})],{"B_profile_direction","O_connection_support"}),
 ("plain supported value","The connection duration is 0.14 s",[obs("duration",W,0.14,"connection duration (s)")],set()),
]
bad=0
for name,st,cited,exp in T:
    got=set(check_claim(st,cited))
    ok=got==exp; bad+=not ok
    print("OK " if ok else "BAD", name, sorted(got))
print("failures:",bad)
