# VWSN Network Security Research — Implementation Artefacts

**Dr. Mohammad Equebal Hussain**  
PhD Thesis: *Network Security for Virtual Wireless Sensor Networks in Cloud Computing*  
Suresh Gyan Vihar University (SGVU), Jaipur | 2018–2023  
UGC-NET (Computer Science) — 99.6 Percentile, June 2024

---

## Repository Structure

```
vwsn_repo/
├── data/
│   └── vwsn_agricultural_sensor_data.csv   # 2000-sample VWSN IoT sensor dataset
├── notebooks/
│   └── PPP_GaussianNB_VWSN_Insect_Monitoring.py  # Play-Pause-Play ML model
├── src/
│   ├── race_engine/
│   │   ├── race_engine.c    # RACE: Real-time Aho-Corasick Engine (C)
│   │   └── bench.c          # Performance benchmark
│   └── dlp_demo/
│       └── dlp_engine.py    # DLP regex engine with confidence scoring
└── docs/
    ├── FIVE_TIER_SECURITY_MODEL.md          # Complete 5-tier model articulation
    ├── SDN_CSS_vs_ODL_vs_ONOS_Comparison.md # SDN HA solution comparison
    ├── 01_feature_distributions.png
    ├── 02_feature_correlation.png
    ├── 03_classifier_comparison.png
    ├── 04_incremental_learning.png
    ├── 05_gnb_final_metrics.png
    └── 06_race_complexity_benchmark.png
```

---

## Quick Start

### 1. GaussianNB Play-Pause-Play Model
```bash
cd notebooks
python3 PPP_GaussianNB_VWSN_Insect_Monitoring.py
```
Produces: EDA, correlation analysis, GNB training, comparison vs RF & SVM, incremental learning demo.

**Key result: GNB achieves 95.85% accuracy (10-fold CV), competitive with RF (97.1%) and SVM (97.5%), while uniquely supporting `partial_fit` for the PPP Pause Phase.**

### 2. RACE Engine (C)
```bash
cd src/race_engine
gcc -O2 -o race_engine race_engine.c
./race_engine
```
Demos: IoT payload threat detection, DLP pattern matching, performance benchmark.

### 3. DLP Engine (Python)
```bash
cd src/dlp_demo
python3 dlp_engine.py
```
Demos: credit card detection with Luhn validation, API key detection, RSA key leak detection.
All 5 test cases pass.

---

## Key Publications

1. **Hussain, M.E., Qayyum, M., Hussain, M.R. & Hussain, R.** (2019). Effective and Secure vWSN Applications in a Virtualized Cloud Computing Environment. *IJCNIS*, 11(2). DOI: [10.17762/ijcnis.v11i2.3920](https://doi.org/10.17762/ijcnis.v11i2.3920) **[Scopus]**

2. **Hussain, M.E. & Hussain, R.** (2021). Real-Time Aho-Corasick Implementation of String Matching Technique Suitable for Smart IoT. *SMART GENCON 2021*, IEEE. DOI: [10.1109/SMARTGENCON51891.2021.9645846](https://doi.org/10.1109/SMARTGENCON51891.2021.9645846)

3. **Hussain, M.E. & Hussain, R.** (2021). Cloud Security as a Service Using Data Loss Prevention: Challenges and Solution. In *Internet of Things and Connected Technologies*, Springer. ISBN: 978-3-030-94507-7

4. **Hussain, M.E. et al.** (2021). Integration of Machine Learning Techniques in Virtual Wireless Sensor Network for Insect Monitoring. *Journal of Physics: Conference Series*, 1998(1), 012031. DOI: [10.1088/1742-6596/1998/1/012031](https://doi.org/10.1088/1742-6596/1998/1/012031) **[Scopus]**

---

## Research Summary

| Component | Contribution | Status |
|:---|:---|:---|
| VWSN Architecture | Replace physical WSN with VMs/Docker on cloud | ✅ Implemented |
| Three-Tier Security Model | Routing → vFW → Shared Network layers | ✅ Validated (STRIDE) |
| SDN-CSS | Lightweight HA clustering for SDN controllers | ✅ Proof-of-concept |
| RACE Engine | Real-time Aho-Corasick IDS for IoT payloads | ✅ Benchmarked |
| DLP Engine | Regex + proximity scoring for cloud data protection | ✅ Implemented |
| PPP ML Model | GaussianNB for VWSN insect monitoring | ✅ 95.85% accuracy |
| Five-Tier Model | Extended security architecture (Tiers 4–5) | 🔲 Future work |
| Federated Learning | Privacy-preserving VWSN anomaly detection | 🔲 Future work |

---

## Contact
- Email: mohussi@yahoo.co.in
- Mobile: +91 7674888001
- Location: Hyderabad, Telangana, India
