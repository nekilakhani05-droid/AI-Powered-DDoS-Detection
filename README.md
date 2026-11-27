
🛡️ NetGuard AI – Intelligent Network Threat Analysis System

An intelligent network traffic monitoring and threat classification system that uses machine learning to identify potentially malicious network activities. The platform analyzes network traffic, estimates threat probability, assigns a security risk level, and provides understandable explanations for detected threats.

Built using Python, machine learning algorithms, and Streamlit, this project provides an interactive environment for analyzing network traffic and identifying suspicious behavior.

🚀 Project Overview

NetGuard AI is designed to support network security analysis by distinguishing between normal network communication and potentially harmful traffic.

The system processes network traffic records and applies trained machine learning models to predict whether an activity is benign or malicious. It also provides risk assessments and rule-based explanations to help users understand the prediction.

✨ Key Capabilities
Traffic Data Exploration: Analyze network traffic distributions, correlations, and unusual data patterns.
Machine Learning Classification: Train and compare multiple classification algorithms.
Network Feature Extraction: Generate useful features from IP addresses, ports, timestamps, URLs, and traffic statistics.
Threat Probability Estimation: Calculate the likelihood that a network record represents an attack.
Risk Assessment: Convert prediction probabilities into a security risk score between 0 and 100.
Threat Explanation: Display understandable reasons behind suspicious traffic classifications.
Interactive Traffic Testing: Enter network information manually to evaluate individual records.
Bulk Traffic Evaluation: Upload CSV files to analyze multiple network records.
Security Reporting: Generate downloadable reports containing detection results.
Visualization Dashboard: Explore traffic classifications and risk levels through an interactive interface.
🧰 Technology Stack
Component	Technologies
Programming Language	Python
Web Dashboard	Streamlit
Data Processing	Pandas, NumPy
Machine Learning	Scikit-learn, XGBoost
Advanced Models	LightGBM, CatBoost
Data Balancing	SMOTE
Data Visualization	Plotly, Matplotlib, Seaborn
Model Storage	Joblib
Report Generation	FPDF2
📂 Dataset Information

The project uses a network traffic dataset named cybersecurity.csv, containing approximately 10,000 simulated network records.

The dataset includes information about network communication, traffic volume, client details, timestamps, and attack labels.

Main Dataset Attributes
Feature	Description
timestamp	Time of network activity
src_ip	Source IP address
dst_ip	Destination IP address
src_port	Source communication port
dst_port	Destination communication port
protocol	Network protocol
bytes_sent	Number of bytes transmitted
bytes_received	Number of bytes received
user_agent	Client identification information
url	Requested URL
is_internal_traffic	Indicates internal network communication
label	Classification target
attack_type	Category of network activity
Dataset Distribution
Total records: 10,000
Normal traffic: 9,600 (96%)
Malicious traffic: 400 (4%)

The classification target contains two categories:

0 – Benign traffic
1 – Attack traffic
🧠 Machine Learning Approach

Several classification algorithms are evaluated to identify a suitable model for network threat classification.

The algorithms explored include:

Logistic Regression
Decision Tree
Random Forest
XGBoost
LightGBM
CatBoost
Stacking Ensemble

The models are evaluated using precision, recall, F1-score, ROC-AUC, and other classification metrics.

Feature Engineering

The preprocessing pipeline generates additional information from the original network records, including:

Time-based traffic characteristics.
Source and destination IP privacy indicators.
Network protocol and port information.
Suspicious URL pattern indicators.
User-agent classification.
Total traffic volume and byte ratios.
Port-frequency behavioral characteristics.

Feature transformations are fitted using training data to reduce data leakage.

📊 Model Evaluation

The following table summarizes representative results from the experiments.

Algorithm	Precision	Recall	F1-Score	ROC-AUC
Logistic Regression	0.320	0.487	0.386	0.884
Decision Tree	0.442	0.425	0.433	0.743
Random Forest	0.402	0.562	0.469	0.891
XGBoost	0.53–0.57	0.49–0.54	0.52–0.54	0.91–0.93
LightGBM	0.594	0.512	0.550	0.910
XGBoost with additional anomaly features	0.540–0.57	0.588–0.613	0.563–0.59	0.913–0.916

Note: These are experimental results on a simulated dataset. Performance on real network traffic may differ.

🔍 Threat Detection and Risk Analysis

When a traffic record is submitted, the system performs the following operations:

Processes the provided network information.
Extracts the required features.
Passes the processed data to the trained classification model.
Predicts whether the traffic is benign or malicious.
Calculates the attack probability and risk score.
Generates explanations using predefined security rules.
Example Detection Output
text
Traffic Classification: ATTACK

Attack Probability: 96.48%

Risk Level: CRITICAL

Detected Indicators:
- Suspicious SQL injection pattern found in URL.
- User-agent matches a known automated security testing tool.

📁 Project Organization
text
NetGuard-AI/
│
├── dataset/
│   └── cybersecurity.csv
│
├── notebook/
│   ├── 01_EDA.py
│   ├── 02_PREPROCESSING.py
│   ├── 03_MODEL_TRAINING.py
│   ├── 04_RECALL_AT_PRECISION_FLOOR.py
│   ├── 05_CV_THRESHOLD_SELECTION.py
│   ├── 06_ALL_MODELS_TEST_EVAL.py
│   ├── 07_EXPANDED_SEARCH_AND_ALT_MODELS.py
│   ├── 08_TARGETED_ANOMALY_FEATURES.py
│   ├── 09_TRAIN_FINAL_MODEL.py
│   ├── 10_DDOS_PREDICTION.py
│   ├── 11_PROBABILITY.py
│   ├── 12_RISK_SCORE_AND_EXPLANATION.py
│   ├── 13_SECURITY_REPORT.py
│   └── 14_DASHBOARD.py
│
├── feature_pipeline.py
├── inference_engine.py
├── requirements.txt
├── .gitignore
└── README.md

⚙️ Installation and Setup
1. Clone the repository
bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd NetGuard-AI

2. Create a virtual environment
bash
python -m venv venv


Activate it:

Windows:

bash
venv\Scripts\activate


Linux / macOS:

bash
source venv/bin/activate

3. Install dependencies
bash
pip install -r requirements.txt

4. Prepare the dataset

Place the cybersecurity.csv file inside the dataset/ directory.

5. Train the machine learning model
bash
python notebook/09_TRAIN_FINAL_MODEL.py

6. Start the application
bash
python -m streamlit run notebook/14_DASHBOARD.py

📈 Dashboard Modules

The dashboard provides three main sections:

1. Security Overview

Summary of analyzed network records.
Benign versus malicious traffic distribution.
Risk-level visualization.

2. Individual Traffic Analysis

Enter network traffic information.
Generate an instant classification.
View attack probability and risk score.
Read explanations for suspicious activity.

3. Batch Traffic Analysis

Upload network traffic CSV files.
Analyze multiple records together.
Filter detection results.
Download security analysis reports.
⚠️ Known Limitations

Although the system demonstrates machine learning-based network threat analysis, there are some limitations:

The dataset contains only 400 malicious records, which limits the available training examples.
The dataset is simulated and may not represent all characteristics of real-world network traffic.
Unique IP addresses across records prevent reliable session-based behavioral analysis.
Some attack categories require traffic history and time-window analysis rather than individual record classification.
Model performance can vary depending on data splitting, random seeds, and threshold selection.
Certain engineered features may reflect characteristics of the synthetic dataset rather than general network attack behavior.

The current implementation should be treated as a research and educational prototype, not a production-grade intrusion prevention system.

🔮 Possible Future Enhancements
Integrate real-time network traffic monitoring.
Introduce time-window-based behavioral analysis.
Improve detection using larger and more diverse datasets.
Add SHAP-based model interpretation.
Develop automated security alert notifications.
Integrate with SIEM platforms.
Evaluate the model against independently collected network traffic.
🎯 Project Objective

The primary objective of NetGuard AI is to demonstrate how machine learning can support network security by identifying suspicious traffic patterns, estimating potential threats, and presenting detection results in an understandable format.

The project combines data analysis, machine learning, feature engineering, and interactive visualization into one network security analysis platform.

Project: NetGuard AI – Intelligent Network Threat Analysis System
Domain: Artificial Intelligence and Cybersecurity
Framework: Python and Streamlit
Application: Network Traffic Classification and Threat Detection
