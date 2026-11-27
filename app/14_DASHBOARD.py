

from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from fpdf import FPDF

from inference_engine import load_artifacts, predict, generate_security_report


DATA_PATH = Path(__file__).resolve().parent.parent / "dataset" / "cybersecurity.csv"

REQUIRED = [
    "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
    "protocol", "bytes_sent", "bytes_received", "user_agent",
    "url", "is_internal_traffic"
]

BANDS = ["Low", "Medium", "High", "Critical"]

COLORS = {
    "Low": "#00e5a0",
    "Medium": "#ffd43b",
    "High": "#ff8c42",
    "Critical": "#ff3864"
}


# ==================== PAGE CONFIGURATION ====================

st.set_page_config(
    page_title="Network Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)


# ==================== NEON CYBERSECURITY THEME ====================

st.markdown("""
<style>

.stApp {
    background: radial-gradient(
        ellipse at top left,
        #20205a 0%,
        #10152f 45%,
        #080d1b 100%
    );
    color: #f1f5ff;
}

[data-testid="stHeader"] {
    background: transparent;
}

[data-testid="stAppViewContainer"] {
    background: transparent;
}

h1 {
    color: #ffffff !important;
    font-weight: 900 !important;
    letter-spacing: -1px;
    text-shadow: 0 0 18px rgba(0, 229, 255, 0.35);
}

h2, h3 {
    color: #62eaff !important;
    font-weight: 800 !important;
}

p, label {
    color: #d4ddf5;
}

[data-testid="stCaptionContainer"] p {
    color: #9aadd0 !important;
}

[data-testid="stTabs"] {
    border-bottom: 1px solid #35436c;
}

[data-testid="stTabs"] button {
    color: #b9c7e8 !important;
    font-weight: 700 !important;
    padding: 14px 18px;
}

[data-testid="stTabs"] button[aria-selected="true"] {
    color: #00e5ff !important;
    border-bottom: 3px solid #00e5ff !important;
    text-shadow: 0 0 12px #00e5ff;
}

[data-testid="stMetric"] {
    background: linear-gradient(
        145deg,
        #202b52,
        #151d3b
    );
    border: 1px solid #40558a;
    border-radius: 16px;
    padding: 20px;
    box-shadow: 0 0 18px rgba(0, 229, 255, 0.10);
}

[data-testid="stMetricLabel"] {
    color: #9eb6e8 !important;
    font-weight: 700 !important;
}

[data-testid="stMetricValue"] {
    color: #00e5ff !important;
    font-weight: 900 !important;
    text-shadow: 0 0 12px rgba(0, 229, 255, 0.3);
}

div[data-testid="stForm"] {
    background: linear-gradient(
        145deg,
        #192548,
        #111a35
    );
    border: 1px solid #5267a5;
    border-radius: 18px;
    padding: 25px;
    box-shadow: 0 0 25px rgba(119, 75, 255, 0.15);
}

[data-baseweb="input"] {
    background: #253458 !important;
    border: 1px solid #526b9e !important;
    border-radius: 9px !important;
}

[data-baseweb="input"] input {
    color: #ffffff !important;
}

[data-baseweb="select"] > div {
    background: #253458 !important;
    color: white !important;
    border-color: #526b9e !important;
}

[data-baseweb="select"] input {
    color: white !important;
}

[data-testid="stNumberInput"] button {
    background: #334b78 !important;
    color: #00e5ff !important;
}

[data-testid="stCheckbox"] label {
    color: #e0eaff !important;
}

.stButton > button,
.stFormSubmitButton > button {
    background: linear-gradient(
        110deg,
        #6938ef,
        #c026d3,
        #ed267a
    );
    color: white !important;
    border: none !important;
    border-radius: 10px !important;
    font-weight: 800 !important;
    padding: 12px 24px;
    box-shadow: 0 0 18px rgba(192, 38, 211, 0.35);
    transition: 0.3s;
}

.stButton > button:hover,
.stFormSubmitButton > button:hover {
    background: linear-gradient(
        110deg,
        #8b5cf6,
        #ec4899
    );
    transform: translateY(-3px);
    box-shadow: 0 0 25px rgba(236, 72, 153, 0.6);
}

[data-testid="stFileUploader"] {
    background: #192548;
    border: 1px dashed #00d9ff;
    border-radius: 14px;
    padding: 15px;
}

[data-testid="stDataFrame"] {
    background: #192548;
    border: 1px solid #5369a1;
    border-radius: 12px;
}

[data-testid="stAlert"] {
    border-radius: 12px;
}

[data-testid="stDownloadButton"] button {
    background: linear-gradient(
        110deg,
        #087eaa,
        #5145cd
    );
    color: white !important;
    border: none;
    border-radius: 10px;
    font-weight: 700;
}

[data-testid="stDownloadButton"] button:hover {
    background: linear-gradient(
        110deg,
        #00b8d9,
        #8247e5
    );
}

hr {
    border-color: #394b79;
}

</style>
""", unsafe_allow_html=True)


# ==================== MODEL SETUP ====================

@st.cache_resource
def get_artifacts():
    return load_artifacts()


artifacts = None


def score(df):
    missing = [c for c in REQUIRED if c not in df.columns]

    if missing:
        raise ValueError("Missing columns: " + ", ".join(missing))

    if df.empty:
        raise ValueError("The file has no rows.")

    return predict(df, artifacts)


@st.cache_data
def demo_results(modified_time):
    df = pd.read_csv(DATA_PATH)
    return score(df.sample(min(500, len(df)), random_state=42))


# ==================== CSV EXPORT ====================

def safe_csv(df):

    def clean(v):
        if isinstance(v, str) and v.startswith(
            ("=", "+", "-", "@", "\t", "\r")
        ):
            return "'" + v

        return v

    return df.apply(
        lambda col: col.map(clean)
    ).to_csv(index=False).encode("utf-8")


# ==================== PDF REPORT ====================

def pdf_bytes(text):

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Courier", size=8)

    pdf.multi_cell(
        0,
        4,
        text.encode("latin-1", "replace").decode("latin-1")
    )

    return bytes(pdf.output())


# ==================== SUMMARY AND CHARTS ====================

def show_summary(results, key):

    attacks = int(
        (results["prediction"] == "Attack").sum()
    )

    cols = st.columns(4)

    cols[0].metric(
        "Total Records",
        f"{len(results):,}"
    )

    cols[1].metric(
        "Flagged Attacks",
        f"{attacks:,}"
    )

    cols[2].metric(
        "Predicted Benign",
        f"{len(results) - attacks:,}"
    )

    cols[3].metric(
        "Attack Rate",
        f"{attacks / len(results):.1%}"
    )

    left, right = st.columns(2)

    pie = px.pie(
        results,
        names="prediction",
        hole=0.55,
        title="Traffic Prediction Distribution",
        color="prediction",
        color_discrete_map={
            "Attack": "#ff3864",
            "Benign": "#00e5a0"
        }
    )

    pie.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#e0eaff"),
        title_font_size=19,
        legend=dict(font=dict(color="#e0eaff")),
        margin=dict(t=55, b=20, l=20, r=20)
    )

    pie.update_traces(
        textfont=dict(color="#ffffff", size=13),
        marker=dict(line=dict(color="#10152f", width=3))
    )

    left.plotly_chart(
        pie,
        key=f"{key}_pie",
        use_container_width=True
    )

    counts = results["risk_band"].value_counts().reindex(
        BANDS,
        fill_value=0
    )

    bar = px.bar(
        x=BANDS,
        y=counts.values,
        color=BANDS,
        color_discrete_map=COLORS,
        title="Security Risk Classification",
        labels={
            "x": "Risk Level",
            "y": "Number of Records"
        }
    )

    bar.update_layout(
        showlegend=False,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#e0eaff"),
        title_font_size=19,
        xaxis=dict(
            title_font=dict(color="#00e5ff"),
            tickfont=dict(color="#e0eaff")
        ),
        yaxis=dict(
            title_font=dict(color="#00e5ff"),
            tickfont=dict(color="#e0eaff"),
            gridcolor="#35436c"
        ),
        margin=dict(t=55, b=30, l=30, r=20)
    )

    bar.update_traces(
        marker_line_color="#ffffff",
        marker_line_width=0.8
    )

    right.plotly_chart(
        bar,
        key=f"{key}_bar",
        use_container_width=True
    )


# ==================== MAIN DASHBOARD ====================

st.title("🛡️ Network Security & DDoS Detection")

st.caption(
    "AI-Powered Network Traffic Monitoring | "
    "Attack Detection | Risk Assessment"
)


try:
    artifacts = get_artifacts()

except FileNotFoundError as error:

    st.error(
        f"{error}\n\nRun: python notebook/09_TRAIN_FINAL_MODEL.py"
    )

    st.stop()


threshold = artifacts["threshold"]

st.caption(
    f"A record is predicted as Attack when its model score is at least "
    f"{threshold * 100:.1f}/100. Risk bands are separate labels, so a High or "
    f"Critical record can still be predicted Benign."
)


overview, live, batch, performance = st.tabs([
    "📊 Security Overview",
    "🔍 Live Detection",
    "📁 Batch Analysis",
    "📈 Model Performance"
])


# ==================== SECURITY OVERVIEW ====================

with overview:

    st.subheader("Security Monitoring Overview")

    if DATA_PATH.exists():

        st.caption(
            "Demo sample of up to 500 rows from your dataset (not live traffic). "
            "It can include training rows, so don't use it to judge accuracy."
        )

        try:
            show_summary(
                demo_results(DATA_PATH.stat().st_mtime),
                "overview"
            )

        except Exception as error:
            st.error(f"Could not score the dataset: {error}")

    else:
        st.info(
            "Add dataset/cybersecurity.csv to see the demo overview."
        )


# ==================== LIVE DETECTION ====================

with live:

    st.subheader("Real-Time Traffic Analysis")

    with st.form("live_form"):

        a, b, c = st.columns(3)

        protocol = a.selectbox(
            "Protocol",
            ["TCP", "UDP", "ICMP"]
        )

        src_port = a.number_input(
            "Source port",
            0,
            65535,
            51515
        )

        dst_port = a.number_input(
            "Destination port",
            0,
            65535,
            80
        )

        src_ip = b.text_input(
            "Source IP",
            "192.168.1.10"
        )

        dst_ip = b.text_input(
            "Destination IP",
            "10.0.0.5"
        )

        internal = b.checkbox(
            "Internal traffic",
            value=True
        )

        sent = c.number_input(
            "Bytes sent",
            min_value=0,
            value=500
        )

        received = c.number_input(
            "Bytes received",
            min_value=0,
            value=1500
        )

        user_agent = st.text_input(
            "User agent",
            "Mozilla/5.0 Chrome/120.0"
        )

        url = st.text_input(
            "URL (leave blank for non-HTTP traffic)"
        )

        submitted = st.form_submit_button(
            "🔍 Analyze Traffic",
            type="primary"
        )


    if submitted:

        record = pd.DataFrame([{
            "timestamp": datetime.now().strftime("%d-%m-%Y %H:%M"),
            "src_ip": src_ip.strip(),
            "dst_ip": dst_ip.strip(),
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "bytes_sent": sent,
            "bytes_received": received,
            "user_agent": user_agent,
            "url": url.strip() or None,
            "is_internal_traffic": int(internal),
        }])

        try:
            row = score(record).iloc[0]

        except Exception as error:
            st.error(f"Could not analyze this record: {error}")

        else:

            if row["prediction"] == "Attack":
                st.error("🚨 Predicted: Attack")

            else:
                st.success("✅ Predicted: Benign")

            left, right = st.columns(2)

            gauge = go.Figure(
                go.Indicator(
                    mode="gauge+number",
                    value=row["risk_score"],
                    title={
                        "text": f"Risk: {row['risk_band']}",
                        "font": {"color": "#62eaff"}
                    },
                    number={
                        "font": {"color": "#ffffff"}
                    },
                    gauge={
                        "axis": {
                            "range": [0, 100],
                            "tickcolor": "#e0eaff"
                        },
                        "bar": {
                            "color": row["risk_color"]
                        },
                        "bgcolor": "#202b52",
                        "bordercolor": "#5267a5",
                        "threshold": {
                            "line": {
                                "color": "#ffffff",
                                "width": 4
                            },
                            "value": threshold * 100
                        }
                    }
                )
            )

            gauge.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#ffffff")
            )

            left.plotly_chart(
                gauge,
                use_container_width=True
            )

            right.metric(
                "Model Score",
                f"{row['probability']:.2%}"
            )

            right.subheader("Rule-Based Explanation")

            for reason in row["explanation"].split("; "):

                if (
                    row["prediction"] == "Benign"
                    and reason.startswith("No specific rule")
                ):
                    reason = "No specific rule triggered."

                right.write(f"- {reason}")

            right.caption(
                "These are simple rules, not an exact explanation of the model."
            )


# ==================== BATCH ANALYSIS ====================

with batch:

    st.subheader("Bulk Network Traffic Analysis")

    upload = st.file_uploader(
        "Upload a traffic CSV",
        type="csv"
    )

    use_demo = st.checkbox(
        "Use the demo sample",
        disabled=not DATA_PATH.exists()
    )

    results = None

    try:

        if upload is not None:
            results = score(pd.read_csv(upload))

        elif use_demo:
            results = demo_results(DATA_PATH.stat().st_mtime)

    except Exception as error:
        st.error(f"Could not analyze the file: {error}")


    if results is not None:

        show_summary(results, "batch")

        a, b = st.columns(2)

        wanted_pred = a.multiselect(
            "Prediction",
            ["Attack", "Benign"],
            ["Attack", "Benign"]
        )

        wanted_band = b.multiselect(
            "Risk band",
            BANDS,
            BANDS
        )

        view = results[
            results["prediction"].isin(wanted_pred)
            & results["risk_band"].isin(wanted_band)
        ]

        view = view.drop(
            columns="risk_color"
        ).sort_values(
            "risk_score",
            ascending=False
        )

        st.subheader("Analyzed Traffic Records")

        st.dataframe(
            view,
            hide_index=True,
            use_container_width=True
        )

        report = generate_security_report(results)

        st.caption(
            "The CSV has the filtered rows. TXT and PDF summarize the whole batch."
        )

        x, y, z = st.columns(3)

        x.download_button(
            "⬇ Download CSV",
            safe_csv(view),
            "results.csv",
            "text/csv"
        )

        y.download_button(
            "⬇ Download TXT Report",
            report,
            "security_report.txt",
            "text/plain"
        )

        z.download_button(
            "⬇ Download PDF Report",
            pdf_bytes(report),
            "security_report.pdf",
            "application/pdf"
        )


# ==================== MODEL PERFORMANCE ====================

with performance:

    st.subheader("Machine Learning Model Performance")

    metrics = artifacts["metrics"]

    names = [
        "accuracy",
        "precision",
        "recall",
        "f1",
        "roc_auc"
    ]

    table = pd.DataFrame({
        "Metric": [
            "Accuracy",
            "Precision",
            "Recall",
            "F1",
            "ROC AUC"
        ],

        "Validation": [
            metrics[f"val_{n}"] for n in names
        ],

        "Test": [
            metrics[f"test_{n}"] for n in names
        ],
    })

    st.dataframe(
        table.style.format({
            "Validation": "{:.3f}",
            "Test": "{:.3f}"
        }),
        hide_index=True,
        use_container_width=True
    )

    st.warning(
        "About 96% of this dataset is benign, so accuracy alone is misleading. "
        "Look at precision, recall and F1."
    )
