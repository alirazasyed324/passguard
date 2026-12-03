import streamlit as st
from passguard import analyze_password_and_breach, generate_passphrase

st.set_page_config(page_title="PassGuard", page_icon="🔐", layout="centered")

st.title("🔐 PassGuard — Password Strength, Passphrase & Breach Checker")
st.caption("Privacy-first check: passwords are never logged or stored, and breach checks use SHA-1 + k-anonymity.")

if "candidate_pw" not in st.session_state:
    st.session_state.candidate_pw = ""

col1, col2, col3 = st.columns([2, 1, 1])
with col1:
    word_count = st.slider("Passphrase words", min_value=3, max_value=7, value=4)
with col2:
    sep_choice = st.selectbox("Separator", options=["-", "_", ".", " "], index=0)
with col3:
    add_num = st.checkbox("Add number", value=True)

if st.button("Generate Passphrase"):
    st.session_state.candidate_pw = generate_passphrase(
        num_words=word_count,
        separator=sep_choice,
        add_number=add_num,
    )

entered_pw = st.text_input(
    "Enter or test a password / passphrase",
    value=st.session_state.candidate_pw,
    type="password",
    help="Characters are hidden and never written to disk or logs.",
)

if st.button("Check Security") or entered_pw:
    if entered_pw:
        report = analyze_password_and_breach(entered_pw)
        st.divider()
        st.subheader("Security Report")

        m1, m2, m3 = st.columns(3)
        m1.metric("Strength", str(report["strength"] or "Evaluated"))
        m2.metric("Entropy (bits)", f"{report['entropy']:.1f}" if isinstance(report["entropy"], (int, float)) else "N/A")

        if report["breach_error"]:
            m3.metric("Breach Status", "Unavailable")
            st.warning(report["breach_error"])
        elif report["breach_count"] and report["breach_count"] > 0:
            m3.metric("Breach Count", f"{report['breach_count']:,}")
            st.error("This password/passphrase appeared in known data breaches. Choose another one.")
        else:
            m3.metric("Breach Count", "0")
            st.success("Not found in known HIBP breach ranges.")

        for tip in report.get("feedback", []):
            st.write(f"- {tip}")
