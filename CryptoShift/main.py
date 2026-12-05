"""LatticeScope. Uso: streamlit run main.py. Demo LWE não é para produção."""
from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True)
class LWEParams:
    n: int = 32
    q: int = 3329
    m: int = 64
    sigma: float = 1.0


def keygen(p, rng=None):
    rng = rng or np.random.default_rng()
    A = rng.integers(0, p.q, size=(p.m, p.n), dtype=np.int64)
    s = rng.integers(0, p.q, size=p.n, dtype=np.int64)
    e = np.rint(rng.normal(0, p.sigma, size=p.m)).astype(np.int64)
    return (A, (A @ s + e) % p.q), s


def encrypt_bit(pk, bit, p, rng=None):
    rng = rng or np.random.default_rng()
    A, b = pk
    r = rng.integers(0, 2, size=p.m, dtype=np.int64)
    return (A.T @ r) % p.q, (int(b @ r) + bit * (p.q // 2)) % p.q


def decrypt_bit(s, ct, p):
    u, v = ct
    d = int((v - s @ u) % p.q)
    bit = int(p.q // 4 < d < 3 * p.q // 4)
    noise = ((d - bit * (p.q // 2) + p.q // 2) % p.q) - p.q // 2
    return bit, noise


def encrypt_text(pk, text, p, rng=None):
    bits = [(byte >> i) & 1 for byte in text.encode("utf-8") for i in range(7, -1, -1)]
    return [encrypt_bit(pk, b, p, rng) for b in bits]


def decrypt_text(s, cts, p):
    res = [decrypt_bit(s, ct, p) for ct in cts]
    bits, noises = [r[0] for r in res], [r[1] for r in res]
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return out.decode("utf-8", errors="replace"), noises


ALGORITHMS = [
    ("RSA-2048", "Assinatura/KEM", "Shor", 112, 0, False),
    ("RSA-3072", "Assinatura/KEM", "Shor", 128, 0, False),
    ("ECDSA/ECDH P-256", "Assinatura/KEX", "Shor", 128, 0, False),
    ("Ed25519 / X25519", "Assinatura/KEX", "Shor", 128, 0, False),
    ("AES-128", "Simétrico", "Grover", 128, 64, False),
    ("AES-256", "Simétrico", "Grover", 256, 128, True),
    ("SHA-256 (preimagem)", "Hash", "Grover", 256, 128, True),
    ("ML-KEM-512", "KEM", "—", 128, 128, True),
    ("ML-KEM-768", "KEM", "—", 192, 192, True),
    ("ML-KEM-1024", "KEM", "—", 256, 256, True),
    ("ML-DSA-65", "Assinatura", "—", 192, 192, True),
    ("SLH-DSA-128s", "Assinatura", "—", 128, 128, True),
]


def algorithms_table():
    return [
        {"Algoritmo": a, "Tipo": t, "Ataque": atk,
         "Clássica (bits)": c, "Pós-quântica (bits)": pq,
         "Seguro PQ": "✅" if ok else "❌"}
        for a, t, atk, c, pq, ok in ALGORITHMS
    ]


def mosca(shelf_life, migration_time, years_to_crqc):
    margin = years_to_crqc - (shelf_life + migration_time)
    return margin < 0, margin


def main():
    import pandas as pd
    import streamlit as st

    st.set_page_config(page_title="LatticeScope", page_icon="🔐", layout="wide")
    st.title("🔐 LatticeScope")

    tab1, tab2, tab3 = st.tabs(["Risco (Mosca)", "Comparativo", "LWE"])

    with tab1:
        c1, c2, c3 = st.columns(3)
        x = c1.slider("x · Vida útil do dado (anos)", 0, 50, 10)
        y = c2.slider("y · Tempo de migração (anos)", 0, 20, 5)
        z = c3.slider("z · Anos até o computador quântico", 1, 40, 15)
        risk, margin = mosca(x, y, z)
        if risk:
            st.error(f"Em risco: {abs(margin):.0f} ano(s) de atraso (x + y = {x + y} > z = {z})")
        else:
            st.success(f"Dentro da margem: {margin:.0f} ano(s) de folga")
        st.bar_chart(pd.DataFrame({"Anos": {"x + y": x + y, "z": z}}))

    with tab2:
        df = pd.DataFrame(algorithms_table())
        tipos = st.multiselect("Tipo", sorted(df["Tipo"].unique()),
                               default=list(df["Tipo"].unique()))
        df = df[df["Tipo"].isin(tipos)]
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.bar_chart(df.set_index("Algoritmo")[["Clássica (bits)", "Pós-quântica (bits)"]])

    with tab3:
        c1, c2, c3, c4 = st.columns(4)
        n = c1.slider("n", 8, 128, 32, step=8)
        m = c2.slider("m", 16, 256, 64, step=16)
        q = c3.number_input("q", value=3329, min_value=257, step=2)
        sigma = c4.slider("σ", 0.0, 8.0, 1.0, step=0.5)
        params = LWEParams(n=n, q=int(q), m=m, sigma=sigma)

        msg = st.text_input("Mensagem", "Olá, mundo")
        if st.button("Cifrar e decifrar", type="primary"):
            rng = np.random.default_rng()
            pk, sk = keygen(params, rng)
            cts = encrypt_text(pk, msg, params, rng)
            out, noises = decrypt_text(sk, cts, params)
            a, b = st.columns(2)
            a.metric("Bits cifrados", len(cts))
            b.metric("Limite de ruído (q/4)", params.q // 4)
            (st.success if out == msg else st.error)(f"Decifrado: {out}")
            hist, edges = np.histogram(noises, bins=20)
            st.bar_chart(pd.DataFrame({"bits": hist}, index=[f"{e:.0f}" for e in edges[:-1]]))
            with st.expander("Ciphertext"):
                st.code(f"u[:8] = {cts[0][0][:8].tolist()}\nv     = {cts[0][1]}")


main()
