from pathlib import Path
import streamlit as st
from auditor_core import (
    FAST_ALGORITHMS,
    audit_bcrypt_against_wordlist,
    audit_fast_hash_multithreaded,
    hash_bcrypt,
    hash_fast,
    hash_salted_sha256,
)

st.set_page_config(
    page_title="Password Hash Audit & Defense Lab",
    page_icon="🛡️",
    layout="wide",
)

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0e1013;
        color: #f3f4f6;
    }
    .stTextInput > div > div > input,
    .stTextArea > div > div > textarea,
    .stSelectbox > div > div > div {
        background-color: #181b20;
        color: #f3f4f6;
        border-color: #2d323b;
    }
    .stButton > button {
        background-color: #c81e1e;
        color: #ffffff;
        border: none;
        font-weight: 600;
    }
    .stButton > button:hover {
        background-color: #9b1c1c;
        color: #ffffff;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("Password Hash Audit & Defense Lab")
st.caption("Educational tool for testing hash weaknesses, salting, and slow password hashing.")

default_wordlist_path = Path(__file__).parent / "sample_wordlist.txt"
default_words = (
    default_wordlist_path.read_text(encoding="utf-8")
    if default_wordlist_path.exists()
    else "admin\npassword\nPassword123\nletmein\n"
)

col_left, col_right = st.columns([1, 1.2], gap="large")

with col_left:
    st.subheader("1. Generate Test Hashes")
    test_password = st.text_input("Sample password to hash", value="Password123", type="password")
    fast_algo = st.selectbox("Fast hash algorithm", options=list(FAST_ALGORITHMS), index=2)
    bcrypt_rounds = st.slider("bcrypt cost factor (work rounds)", min_value=8, max_value=14, value=12)

    if test_password:
        fast_digest = hash_fast(test_password, fast_algo)
        salt_hex, salted_digest = hash_salted_sha256(test_password)
        bcrypt_digest = hash_bcrypt(test_password, rounds=bcrypt_rounds)

        st.markdown("**Unsalted Fast Hash**")
        st.code(fast_digest, language="text")

        st.markdown("**Manually Salted SHA-256**")
        st.code(f"Salt: {salt_hex}\nHash: {salted_digest}", language="text")

        st.markdown("**bcrypt Hash (Embedded Salt + Cost)**")
        st.code(bcrypt_digest, language="text")

with col_right:
    st.subheader("2. Wordlist Audit & Defense Comparison")
    target_hash_input = st.text_input(
        "Target hash to audit",
        value=hash_fast("Password123", "sha256") if test_password else "",
    )
    audit_algo = st.selectbox(
        "Audit mode",
        options=["md5", "sha1", "sha256", "sha512", "bcrypt"],
        index=2,
    )
    threads = st.slider("Worker threads (fast hashes)", min_value=1, max_value=32, value=8)

    wordlist_text = st.text_area(
        "Candidate wordlist (one password per line)",
        value=default_words,
        height=200,
    )

    if st.button("Run Audit"):
        candidates = [line for line in wordlist_text.splitlines() if line.strip()]
        if not target_hash_input.strip() or not candidates:
            st.warning("Provide both a target hash and at least one wordlist entry.")
        elif audit_algo == "bcrypt":
            res = audit_bcrypt_against_wordlist(target_hash_input, candidates)
            m1, m2, m3 = st.columns(3)
            m1.metric("Attempts Tested", f"{res['attempts']} / {res['capped_at']} cap")
            m2.metric("Elapsed Time", f"{res['elapsed_sec']:.3f} s")
            m3.metric("Speed", f"{res['attempts_per_sec']:.1f} / sec")

            if res["matched"]:
                st.success(f"Matched password: `{res['password']}`")
            else:
                st.info("No match found within the capped bcrypt attempt budget.")
        else:
            res = audit_fast_hash_multithreaded(
                target_hash=target_hash_input,
                candidates=candidates,
                algorithm=audit_algo,
                max_workers=threads,
            )
            m1, m2, m3 = st.columns(3)
            m1.metric("Attempts", str(res["attempts"]))
            m2.metric("Elapsed Time", f"{res['elapsed_sec']:.4f} s")
            m3.metric("Speed", f"{res['attempts_per_sec']:,.0f} / sec")

            if res["matched"]:
                st.success(f"Matched password: `{res['password']}`")
            else:
                st.warning("No match found in the provided wordlist.")

st.divider()
st.subheader("Key Security Takeaways")
st.markdown(
    """
    * **Why fast hashes fail for passwords:** Algorithms like MD5 and SHA-256 are built for speed and integrity checks, allowing high-throughput guessing.
    * **Why salting matters:** Unique random salts ensure identical passwords produce different hashes and block precomputed lookup tables.
    * **Why `bcrypt` / Argon2 are preferred:** Adaptive work factors slow down each guess, making large-scale offline cracking far costlier.
    """
)
