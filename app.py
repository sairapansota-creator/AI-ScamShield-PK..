import streamlit as st
import pandas as pd
import sqlite3
import re
from datetime import datetime
from urllib.parse import urlparse
import plotly.express as px
import streamlit as st

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="AI ScamShield PK",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- DATABASE ----------------

def init_db():
    conn = sqlite3.connect("scamshield.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            date TEXT,
            scan_type TEXT,
            content TEXT,
            score INTEGER,
            risk TEXT,
            reasons TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_scan(scan_type, content, score, risk, reasons):
    conn = sqlite3.connect("scamshield.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans
        (date, scan_type, content, score, risk, reasons)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M"),
        scan_type,
        content[:500],
        score,
        risk,
        "; ".join(reasons)
    ))

    conn.commit()
    conn.close()


def get_history():
    conn = sqlite3.connect("scamshield.db")
    df = pd.read_sql_query(
        "SELECT * FROM scans ORDER BY id DESC", conn
    )
    conn.close()
    return df


init_db()

# ---------------- SCAM DETECTION ----------------

SCAM_WORDS = [
    "winner", "winning prize", "claim your prize",
    "urgent", "free money", "click here",
    "verify account", "account blocked",
    "send money", "limited time", "congratulations",
    "inaam", "mubarak ho", "jeet gaye",
    "foran paisay", "free gift", "account band",
    "reward", "cash prize", "investment guaranteed"
]

PAYMENT_WORDS = [
    "registration fee", "advance payment",
    "processing fee", "send payment",
    "pay first", "joining fee",
    "registration charges", "pehle paisay",
    "fees jama", "paisa bhejein"
]

BANK_WORDS = [
    "otp", "pin", "password", "bank details",
    "account number", "atm pin", "verification code",
    "share your code", "easypaisa pin",
    "jazzcash pin", "one time password"
]


def analyze_content(content, scan_type):
    text = content.lower()
    score = 0
    reasons = []

    for word in SCAM_WORDS:
        if word in text:
            score += 15
            reasons.append(f"Suspicious phrase detected: {word}")

    for word in PAYMENT_WORDS:
        if word in text:
            score += 25
            reasons.append(f"Advance payment indicator: {word}")

    if scan_type == "OTP & Banking":
        for word in BANK_WORDS:
            if word in text:
                score += 25
                reasons.append(f"Sensitive information request: {word}")

    if scan_type == "Fake Job Offer":
        for word in PAYMENT_WORDS:
            if word in text:
                score += 20
                reasons.append(f"Possible job payment scam: {word}")

    if scan_type in ["SMS Detection", "Fake Job Offer"]:
        if re.search(r"\b\d{10,13}\b", text):
            score += 10
            reasons.append("Phone number detected. Verify its source.")

    score = min(score, 100)

    if score >= 60:
        risk = "High Risk"
    elif score >= 30:
        risk = "Suspicious"
    else:
        risk = "Low Risk"

    if not reasons:
        reasons.append(
            "No known suspicious patterns detected. "
            "This does not guarantee safety."
        )

    return score, risk, reasons


def analyze_url(url):
    score = 0
    reasons = []

    try:
        parsed = urlparse(url.strip())
        host = parsed.hostname or ""
        host = host.lower()

        if parsed.scheme != "https":
            score += 20
            reasons.append("Website does not use HTTPS.")

        if not host or "." not in host:
            score += 30
            reasons.append("Invalid or unusual domain format.")

        if "@" in url:
            score += 25
            reasons.append("URL contains an unusual @ symbol.")

        if len(url) > 100:
            score += 10
            reasons.append("Unusually long URL.")

        if re.search(r"\d+\.\d+\.\d+\.\d+", host):
            score += 30
            reasons.append("URL uses an IP address instead of a domain.")

        suspicious_words = [
            "login-verify", "free-prize", "account-update",
            "claim-reward", "secure-payment", "bank-login"
        ]

        for word in suspicious_words:
            if word in url.lower():
                score += 20
                reasons.append(f"Suspicious URL phrase: {word}")

        if host.count("-") >= 3:
            score += 10
            reasons.append("Domain contains multiple hyphens.")

    except Exception:
        score = 50
        reasons.append("Could not parse this URL.")

    score = min(score, 100)

    if score >= 60:
        risk = "High Risk"
    elif score >= 30:
        risk = "Suspicious"
    else:
        risk = "Low Risk"

    if not reasons:
        reasons.append(
            "No obvious suspicious URL patterns detected. "
            "The website has not been independently verified."
        )

    return score, risk, reasons


def show_result(scan_type, content, result):
    score, risk, reasons = result

    save_scan(scan_type, content, score, risk, reasons)

    st.subheader("🔍 Scan Results")

    if risk == "High Risk":
        st.error("🚨 HIGH RISK - Be very careful!")
    elif risk == "Suspicious":
        st.warning("⚠️ SUSPICIOUS - Verify before trusting.")
    else:
        st.success("✅ LOW RISK - No known warning pattern detected.")

    col1, col2 = st.columns(2)

    col1.metric("Risk Score", f"{score}/100")
    col2.metric("Risk Level", risk)

    st.progress(score / 100)

    st.write("**Analysis Details:**")

    for reason in reasons:
        st.write("•", reason)

    st.info(
        "This is an automated estimate, not a guarantee. "
        "Always verify important messages and websites independently."
    )


# ---------------- CUSTOM DESIGN ----------------

st.markdown("""
<style>
.stApp {
    background-color: #0b1220;
    color: #ffffff;
}

[data-testid="stSidebar"] {
    background-color: #111c30;
}

h1, h2, h3 {
    color: #35c6f4;
}

div[data-testid="stMetric"] {
    background-color: #16243a;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #24415f;
}

.stButton > button {
    background-color: #087fae;
    color: white;
    border-radius: 9px;
    border: none;
    padding: 9px 20px;
}

.stButton > button:hover {
    background-color: #05a6d8;
    color: white;
}

div[data-testid="stForm"] {
    border: 1px solid #24415f;
    border-radius: 12px;
    padding: 15px;
}
</style>
""", unsafe_allow_html=True)

# ---------------- SIDEBAR ----------------

st.sidebar.title("🛡️ ScamShield PK")
st.sidebar.caption("AI-Based Cyber Security System")

menu = st.sidebar.radio(
    "MAIN MENU",
    [
        "🏠 Dashboard",
        "📩 Fake SMS Detection",
        "🔗 Link Checker",
        "🛒 Fake Shopping Detector",
        "💼 Fake Job Detector",
        "🏦 Banking Scam Alert",
        "🤖 AI Safety Chatbot",
        "🧠 Awareness Quiz",
        "📢 Reporting Guide",
        "📊 Scan History"
    ]
)

st.sidebar.markdown("---")
st.sidebar.success("Stay Alert. Stay Protected.")
st.sidebar.caption("Protecting Pakistan from Online Scams 🇵🇰")


# ---------------- DASHBOARD ----------------

if menu == "🏠 Dashboard":

    st.title("🛡️ AI ScamShield PK")
    st.subheader("Your Digital Safety Partner")

    st.write(
        "Detect suspicious messages, links and online fraud patterns."
    )

    df = get_history()

    total = len(df)

    if total:
        safe = len(df[df["risk"] == "Low Risk"])
        suspicious = len(df[df["risk"] == "Suspicious"])
        high = len(df[df["risk"] == "High Risk"])
    else:
        safe = suspicious = high = 0

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Scans", total)
    c2.metric("Low Risk", safe)
    c3.metric("Suspicious", suspicious)
    c4.metric("High Risk", high)

    st.markdown("---")

    st.subheader("🚀 Security Features")

    features = [
        ("📩", "Fake SMS Detection"),
        ("🔗", "Suspicious Link Checker"),
        ("🛒", "Fake Shopping Detector"),
        ("💼", "Fake Job Detection"),
        ("🏦", "Banking Scam Alert"),
        ("🤖", "AI Safety Chatbot"),
        ("🧠", "Scam Awareness Quiz"),
        ("📢", "Reporting Guide"),
    ]

    cols = st.columns(4)

    for i, (emoji, name) in enumerate(features):
        with cols[i % 4]:
            st.info(f"{emoji}\n\n**{name}**")

    if total > 0:
        st.subheader("📈 Scan Analytics")

        counts = df["risk"].value_counts().reset_index()
        counts.columns = ["Risk Level", "Count"]

        fig = px.pie(
            counts,
            names="Risk Level",
            values="Count",
            hole=0.5,
            title="Risk Distribution"
        )

        st.plotly_chart(fig, use_container_width=True)

    st.caption(
        "AI ScamShield PK | University Project | Pakistan"
    )


# ---------------- SMS DETECTION ----------------

elif menu == "📩 Fake SMS Detection":

    st.title("📩 Fake SMS Detection")

    st.write("Paste a suspicious SMS message below.")

    with st.form("sms_form"):
        message = st.text_area(
            "Enter SMS Message",
            placeholder="Example: Congratulations! You won a prize..."
        )

        submitted = st.form_submit_button("🔍 Analyze SMS")

    if submitted:
        if message.strip():
            result = analyze_content(message, "SMS Detection")
            show_result("SMS Detection", message, result)
        else:
            st.warning("Please enter a message first.")


# ---------------- LINK CHECKER ----------------

elif menu == "🔗 Link Checker":

    st.title("🔗 Suspicious Link Checker")

    st.write("Check a URL for suspicious patterns.")

    with st.form("url_form"):
        url = st.text_input(
            "Enter Website URL",
            placeholder="https://example.com"
        )

        submitted = st.form_submit_button("Check Link")

    if submitted:
        if url.strip():
            if not re.match(r"^https?://", url.strip(), re.I):
                st.error("Enter a valid URL starting with http:// or https://")
            else:
                result = analyze_url(url)
                show_result("Link Checker", url, result)
        else:
            st.warning("Please enter a URL.")


# ---------------- SHOPPING DETECTOR ----------------

elif menu == "🛒 Fake Shopping Detector":

    st.title("🛒 Fake Shopping Website Detector")

    st.write("Check shopping website URLs for suspicious indicators.")

    with st.form("shop_form"):
        shop_url = st.text_input("Shopping Website URL")
        submitted = st.form_submit_button("Analyze Website")

    if submitted:
        if shop_url.strip():
            if not re.match(r"^https?://", shop_url.strip(), re.I):
                st.error("Enter a valid URL.")
            else:
                result = analyze_url(shop_url)
                show_result("Shopping Website", shop_url, result)
        else:
            st.warning("Please enter a website URL.")


# ---------------- JOB DETECTOR ----------------

elif menu == "💼 Fake Job Detector":

    st.title("💼 Fake Job Offer Detector")

    st.write("Analyze job offers and work-from-home opportunities.")

    with st.form("job_form"):
        job = st.text_area(
            "Paste Job Offer",
            placeholder="Enter job description or offer..."
        )

        submitted = st.form_submit_button("Analyze Job Offer")

    if submitted:
        if job.strip():
            result = analyze_content(job, "Fake Job Offer")
            show_result("Fake Job Offer", job, result)
        else:
            st.warning("Please enter job details.")


# ---------------- BANKING ALERT ----------------

elif menu == "🏦 Banking Scam Alert":

    st.title("🏦 OTP & Banking Scam Alert")

    st.warning(
        "Never share your OTP, PIN or banking password with anyone."
    )

    with st.form("bank_form"):
        bank_message = st.text_area(
            "Enter Banking Message",
            placeholder="Paste suspicious banking SMS..."
        )

        submitted = st.form_submit_button("Check Banking Message")

    if submitted:
        if bank_message.strip():
            result = analyze_content(
                bank_message, "OTP & Banking"
            )
            show_result("OTP & Banking", bank_message, result)
        else:
            st.warning("Please enter a message.")


# ---------------- CHATBOT ----------------

elif menu == "🤖 AI Safety Chatbot":

    st.title("🤖 AI Safety Assistant")

    st.write("Ask questions about online safety.")

    if "chat" not in st.session_state:
        st.session_state.chat = []

    for role, message in st.session_state.chat:
        with st.chat_message(role):
            st.write(message)

    user_question = st.chat_input(
        "Ask about online scams..."
    )

    if user_question:
        st.session_state.chat.append(
            ("user", user_question)
        )

        q = user_question.lower()

        if any(x in q for x in ["otp", "pin", "password"]):
            answer = (
                "Never share OTP, PIN or passwords. "
                "Contact your bank through its official channel "
                "if you suspect fraud."
            )

        elif any(x in q for x in ["job", "work", "employment"]):
            answer = (
                "Be careful with jobs asking for advance "
                "registration or training fees. Verify the employer."
            )

        elif any(x in q for x in ["link", "website", "url"]):
            answer = (
                "Avoid unknown links. Check the exact domain "
                "and use official websites."
            )

        elif any(x in q for x in ["shopping", "payment", "order"]):
            answer = (
                "Check seller details, return policy and independent "
                "reviews. Avoid paying unknown sellers in advance."
            )

        elif any(x in q for x in ["scam", "fraud", "help"]):
            answer = (
                "Do not send money or share personal information "
                "with suspicious contacts. Preserve evidence and "
                "use official reporting channels."
            )

        else:
            answer = (
                "Stay alert online! Never share sensitive information "
                "and verify unknown contacts through official sources."
            )

        st.session_state.chat.append(
            ("assistant", answer)
        )

        st.rerun()


# ---------------- QUIZ ----------------

elif menu == "🧠 Awareness Quiz":

    st.title("🧠 Cyber Security Awareness Quiz")

    questions = [
        {
            "q": "Should you share your OTP with another person?",
            "options": ["Yes", "No", "Sometimes"],
            "answer": "No",
            "explain": "Never share your OTP."
        },
        {
            "q": "What should you do with an unknown suspicious link?",
            "options": [
                "Open it", "Share it", "Avoid opening it"
            ],
            "answer": "Avoid opening it",
            "explain": "Unknown links may lead to phishing."
        },
        {
            "q": "A job asks for advance registration fees. What should you do?",
            "options": [
                "Pay immediately",
                "Verify the employer",
                "Share bank PIN"
            ],
            "answer": "Verify the employer",
            "explain": "Advance fee requests are a warning sign."
        },
        {
            "q": "Is a website with HTTPS always safe?",
            "options": ["Yes", "No"],
            "answer": "No",
            "explain": "HTTPS encrypts the connection but does not prove trustworthiness."
        },
        {
            "q": "What is phishing?",
            "options": [
                "Online fraud to steal information",
                "A computer game",
                "A safe payment method"
            ],
            "answer": "Online fraud to steal information",
            "explain": "Phishing tricks people into sharing sensitive data."
        },
        {
            "q": "Should you trust every online prize message?",
            "options": ["Yes", "No"],
            "answer": "No",
            "explain": "Unexpected prize messages can be fraudulent."
        },
        {
            "q": "What should you do if you suspect banking fraud?",
            "options": [
                "Ignore it",
                "Contact your bank officially",
                "Share your OTP"
            ],
            "answer": "Contact your bank officially",
            "explain": "Contact your bank through its official channel."
        },
        {
            "q": "Which password is safer?",
            "options": [
                "123456",
                "password",
                "A unique long password"
            ],
            "answer": "A unique long password",
            "explain": "Use unique and strong passwords."
        },
        {
            "q": "Should you verify an online seller before paying?",
            "options": ["Yes", "No"],
            "answer": "Yes",
            "explain": "Check seller identity and independent reviews."
        },
        {
            "q": "What should you do after a suspected online scam?",
            "options": [
                "Preserve evidence and report it",
                "Delete everything",
                "Share more information"
            ],
            "answer": "Preserve evidence and report it",
            "explain": "Keep relevant evidence and report through official channels."
        }
    ]

    if "quiz_index" not in st.session_state:
        st.session_state.quiz_index = 0

    if "quiz_answers" not in st.session_state:
        st.session_state.quiz_answers = {}

    if "quiz_done" not in st.session_state:
        st.session_state.quiz_done = False

    if not st.session_state.quiz_done:

        i = st.session_state.quiz_index
        q = questions[i]

        st.progress((i + 1) / len(questions))

        st.subheader(
            f"Question {i + 1} of {len(questions)}"
        )

        st.write(q["q"])

        selected = st.radio(
            "Choose your answer:",
            q["options"],
            key=f"quiz_{i}"
        )

        if st.button("Next Question"):
            st.session_state.quiz_answers[i] = selected

            if i + 1 < len(questions):
                st.session_state.quiz_index += 1
                st.rerun()
            else:
                st.session_state.quiz_done = True
                st.rerun()

    else:
        score = sum(
            1 for i, q in enumerate(questions)
            if st.session_state.quiz_answers.get(i) == q["answer"]
        )

        st.success(f"Your Score: {score}/10")

        for i, q in enumerate(questions):
            st.write(f"**Q{i + 1}: {q['q']}**")
            st.write(
                "Your answer:",
                st.session_state.quiz_answers.get(i, "Not answered")
            )
            st.write("Correct answer:", q["answer"])
            st.caption(q["explain"])

        if st.button("Restart Quiz"):
            st.session_state.quiz_index = 0
            st.session_state.quiz_answers = {}
            st.session_state.quiz_done = False
            st.rerun()


# ---------------- REPORTING GUIDE ----------------

elif menu == "📢 Reporting Guide":

    st.title("📢 Cybercrime Reporting Guide")

    st.write(
        "If you suspect an online scam, follow these safety steps:"
    )

    steps = [
        "Do not send additional money.",
        "Do not share OTP, PIN or passwords.",
        "Preserve messages, screenshots and transaction records.",
        "Contact your bank or payment provider if money is involved.",
        "Report the incident through the official cybercrime channel."
    ]

    for i, step in enumerate(steps, 1):
        st.write(f"**{i}.** {step}")

    st.markdown("---")

    st.subheader("🇵🇰 Pakistan Cybercrime Reporting")

    st.write("National Cyber Crime Investigation Agency (NCCIA)")

    st.link_button(
        "Visit Official NCCIA Website",
        "https://www.nccia.gov.pk/"
    )

    st.info(
        "Always use official government websites for reporting. "
        "Never submit sensitive information to unofficial contacts."
    )


# ---------------- SCAN HISTORY ----------------

elif menu == "📊 Scan History":

    st.title("📊 Scan History & Reports")

    df = get_history()

    if df.empty:
        st.info("No scan history available yet.")

    else:
        st.metric("Total Scans", len(df))

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        csv = df.to_csv(index=False).encode("utf-8")

        st.download_button(
            "⬇️ Download Scan Report (CSV)",
            data=csv,
            file_name="ScamShield_Report.csv",
            mime="text/csv"
        )

        st.markdown("---")

        if st.button("🗑️ Clear Scan History"):
            conn = sqlite3.connect("scamshield.db")
            conn.execute("DELETE FROM scans")
            conn.commit()
            conn.close()

            st.success("Scan history cleared.")
            st.rerun()


# ---------------- FOOTER ----------------

st.markdown("---")

st.markdown(
    "<center>🛡️ <b>AI ScamShield PK</b> | "
    "Cyber Safety for Everyone 🇵🇰</center>",
    unsafe_allow_html=True
)