# Network Intrusion Detector

Detects malicious network traffic using 2 different approaches: an anomaly deetector that only learns what normal trafic looks like and a random forest trained on labelled attacks.

**Key Findings:** the random forest caught 99/97% of attacks of the type it trained on, but only 0.04 of new attack types. The anomaly detector, which never saw an attack in training, caugth about %77 of the attacks.

**Anomaly detector.** Trained only on normal traffic, so it learns what "normal" looks like. Each new flow gets a score for how unusual it is (Mahalanobis distance), and anything above a cut-off is flagged as
suspicious.

**Random forest.** Trained on both normal and attack traffic, with labels. It uses 100 decision trees: each one decides whether a flow is normal or an attack, and their combined vote is the final answer.

## Results

| | Random forest | Anomaly detector |
|---|---|---|
| Known attack (Friday DDoS): caught | 99.97% | 98.2% |
| Known attack: false alarms | 0.02% | 9.9% |
| New attacks (Wednesday DoS): caught | 0.04% | 77% |
| New attacks: false alarms | 0.08% | 18.6% |


The random forest is almost perfect on the attack it was trained on, but its recall collapses on new ones. It learned the patterns of one specific attack, not what attacks look like in general.

The anomaly detector catches most new attacks because it only needs to know what normal looks like. The cost is false alarms: 18.6% of normal traffic was flagged on Wednesday, too many for a real security team.

The two have opposite strengths, so a real system could combine them: theforest for known attacks, the anomaly detector for new ones.

## Limitations

- The anomaly detector learned "normal" from a single Friday afternoon. Normal traffic varies from day to day, so it raises more false alarms on other days and creates extra work for a security team.
- All the data comes from a simulated lab network, which is less diverse and less unpredictable than a real network facing real attackers.

## Next steps

- Learn "normal" from more days to reduce false alarms
- Train the forest on more attack types
- Test on my own Wireshark captures

## Dataset

CIC-IDS2017, Canadian Institute for Cybersecurity. Sharafaldin, I.,
Habibi Lashkari, A. and Ghorbani, A. A. (2018), "Toward Generating a New
Intrusion Detection Dataset and Intrusion Traffic Characterization",
ICISSP 2018.