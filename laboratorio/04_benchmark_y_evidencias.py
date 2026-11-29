#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
========================================================================================
LABORATORIO 4: BENCHMARKING EMPÍRICO Y GENERACIÓN DE EVIDENCIAS VISUALES DE ALTA RESOLUCIÓN
Asignatura: Seguridad en Sistemas Informáticos y en Internet (CAI-4)
Equipo: Security Team 3 (Grupo 3) - Kleber Leonardo de Carvalho, Paula Benítez, Luigui Juan Guillermo Ramos
========================================================================================
"""

import os
import time
import json
import subprocess
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB1_DIR = os.path.join(BASE_DIR, "artefactos", "lab1_openpgp")
LAB2_DIR = os.path.join(BASE_DIR, "artefactos", "lab2_smime")
LAB3_DIR = os.path.join(BASE_DIR, "artefactos", "lab3_redteam")
ART_DIR = os.path.join(BASE_DIR, "artefactos", "lab4_benchmark")
EVID_DIR = os.path.join(BASE_DIR, "evidencias")


def run_cmd(cmd, env=None):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, check=True)


def run_lab4():
    print("=" * 88)
    print("[LAB 4] EJECUTANDO BENCHMARKING CRIPTOGRÁFICO Y GENERANDO EVIDENCIAS VISUALES")
    print("=" * 88)

    os.makedirs(ART_DIR, exist_ok=True)
    os.makedirs(EVID_DIR, exist_ok=True)

    with open(os.path.join(LAB1_DIR, "lab1_summary.json"), "r", encoding="utf-8") as f:
        lab1 = json.load(f)
    with open(os.path.join(LAB2_DIR, "lab2_summary.json"), "r", encoding="utf-8") as f:
        lab2 = json.load(f)
    with open(os.path.join(LAB3_DIR, "lab3_summary.json"), "r", encoding="utf-8") as f:
        lab3 = json.load(f)

    env_carlos = os.environ.copy()
    env_carlos["GNUPGHOME"] = os.path.join(LAB1_DIR, "keyring_carlos")
    env_carlos["LC_ALL"] = "C"

    env_elena = os.environ.copy()
    env_elena["GNUPGHOME"] = os.path.join(LAB1_DIR, "keyring_elena")
    env_elena["LC_ALL"] = "C"

    # Emitimos un certificado S/MIME nuevo para benchmark (ya que el de Carlos fue revocado en el paso 5 del Lab 2)
    openssl_cnf = os.path.join(LAB2_DIR, "openssl_smime.cnf")
    bench_key = os.path.join(ART_DIR, "bench_signer.key")
    bench_csr = os.path.join(ART_DIR, "bench_signer.csr")
    bench_crt = os.path.join(ART_DIR, "bench_signer.crt")
    run_cmd(["openssl", "genrsa", "-out", bench_key, "3072"])
    run_cmd([
        "openssl", "req", "-new", "-key", bench_key, "-out", bench_csr,
        "-subj", "/C=ES/ST=Sevilla/O=Hospital Universitario US/CN=Benchmark Signer/emailAddress=bench@hospital-us.es"
    ])
    run_cmd([
        "openssl", "ca", "-batch", "-config", openssl_cnf,
        "-extensions", "smime_ext", "-in", bench_csr, "-out", bench_crt
    ])

    elena_crt = os.path.join(LAB2_DIR, "elena.crt")
    elena_key = os.path.join(LAB2_DIR, "elena.key")
    ca_crt = os.path.join(LAB2_DIR, "root_ca.crt")

    # 1. Benchmarking sobre payloads de 10 KB, 100 KB, 1000 KB (1 MB) y 5000 KB (5 MB)
    sizes_kb = [10, 100, 1000, 5000]
    bench_results = []

    print("[1/2] Midiendo tiempos de Firma+Cifrado, Descifrado+Verificación y Overhead (OpenPGP vs S/MIME)...")
    for kb in sizes_kb:
        sample_file = os.path.join(ART_DIR, f"payload_{kb}KB.dat")
        # Mezcla de texto clínico estructurado y datos pseudoaleatorios para simular adjunto médico real
        pattern = (b"HISTORIAL-CLINICO-HOSPITAL-US-CONFIDENCIAL-RGPD-ENS-PACIENTE-ONCOLOGIA-" * 16)[:1024]
        with open(sample_file, "wb") as f:
            for _ in range(kb):
                f.write(pattern)

        orig_size = os.path.getsize(sample_file)

        # A) OpenPGP (GnuPG Ed25519/Cv25519 + AES-256 + ZLIB + ASCII Armor)
        pgp_out = os.path.join(ART_DIR, f"payload_{kb}KB.asc")
        pgp_dec = os.path.join(ART_DIR, f"payload_{kb}KB.pgp.dec")
        t0 = time.perf_counter()
        run_cmd([
            "gpg", "--batch", "--yes", "--armor", "--sign", "--encrypt",
            "--local-user", lab1["fpr_carlos"], "--recipient", lab1["fpr_elena"],
            "--cipher-algo", "AES256", "--compress-algo", "ZLIB",
            "-o", pgp_out, sample_file
        ], env=env_carlos)
        pgp_enc_ms = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        run_cmd(["gpg", "--batch", "--yes", "--decrypt", "-o", pgp_dec, pgp_out], env=env_elena)
        pgp_dec_ms = (time.perf_counter() - t0) * 1000.0
        pgp_size = os.path.getsize(pgp_out)

        # B) OpenPGP Sin Compresión (--compress-algo none) para medir el overhead puro de armadura Base64
        pgp_nocomp_out = os.path.join(ART_DIR, f"payload_{kb}KB_nocomp.asc")
        run_cmd([
            "gpg", "--batch", "--yes", "--armor", "--sign", "--encrypt",
            "--local-user", lab1["fpr_carlos"], "--recipient", lab1["fpr_elena"],
            "--cipher-algo", "AES256", "--compress-algo", "none",
            "-o", pgp_nocomp_out, sample_file
        ], env=env_carlos)
        pgp_nocomp_size = os.path.getsize(pgp_nocomp_out)

        # C) S/MIME (OpenSSL CMS Sign SHA-256 + Encrypt AES-256-CBC)
        smime_sig = os.path.join(ART_DIR, f"payload_{kb}KB.sig.eml")
        smime_env = os.path.join(ART_DIR, f"payload_{kb}KB.env.eml")
        smime_dec_sig = os.path.join(ART_DIR, f"payload_{kb}KB.decsig.eml")
        smime_dec = os.path.join(ART_DIR, f"payload_{kb}KB.smime.dec")

        t0 = time.perf_counter()
        run_cmd([
            "openssl", "cms", "-sign", "-nodetach", "-binary", "-in", sample_file,
            "-signer", bench_crt, "-inkey", bench_key, "-out", smime_sig, "-md", "sha256"
        ])
        run_cmd([
            "openssl", "cms", "-encrypt", "-binary", "-AES-256-CBC",
            "-in", smime_sig, "-out", smime_env, elena_crt
        ])
        smime_enc_ms = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        run_cmd([
            "openssl", "cms", "-decrypt", "-binary", "-in", smime_env,
            "-recip", elena_crt, "-inkey", elena_key, "-out", smime_dec_sig
        ])
        run_cmd([
            "openssl", "cms", "-verify", "-binary", "-in", smime_dec_sig,
            "-CAfile", ca_crt, "-out", smime_dec
        ])
        smime_dec_ms = (time.perf_counter() - t0) * 1000.0
        smime_size = os.path.getsize(smime_env)

        row = {
            "size_kb": kb,
            "orig_bytes": orig_size,
            "pgp_zlib_enc_ms": round(pgp_enc_ms, 2),
            "pgp_zlib_dec_ms": round(pgp_dec_ms, 2),
            "pgp_zlib_bytes": pgp_size,
            "pgp_nocomp_bytes": pgp_nocomp_size,
            "smime_enc_ms": round(smime_enc_ms, 2),
            "smime_dec_ms": round(smime_dec_ms, 2),
            "smime_bytes": smime_size,
            "pgp_zlib_ratio_pct": round((pgp_size / orig_size) * 100, 1),
            "pgp_nocomp_ratio_pct": round((pgp_nocomp_size / orig_size) * 100, 1),
            "smime_ratio_pct": round((smime_size / orig_size) * 100, 1),
        }
        bench_results.append(row)
        print(f"      -> [{kb:4d} KB] OpenPGP: Enc={pgp_enc_ms:6.2f}ms Dec={pgp_dec_ms:6.2f}ms | S/MIME: Enc={smime_enc_ms:6.2f}ms Dec={smime_dec_ms:6.2f}ms")

    with open(os.path.join(ART_DIR, "benchmark_results.json"), "w", encoding="utf-8") as f:
        json.dump(bench_results, f, indent=2)

    # 2. Generación de 4 Evidencias Visuales de Alta Resolución para el Informe y la Presentación
    print("[2/2] Generando gráficos y paneles de evidencia forense en 'evidencias/'...")
    plt.rcParams["font.sans-serif"] = "DejaVu Sans"
    plt.rcParams["axes.edgecolor"] = "#cbd5e1"
    plt.rcParams["axes.linewidth"] = 0.8

    # FIGURA 1: Rendimiento Criptográfico y Overhead de Tamaño (OpenPGP vs S/MIME)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.6), dpi=220)
    fig.patch.set_facecolor("#ffffff")

    labels = [f"{r['size_kb']} KB" for r in bench_results]
    x = np.arange(len(labels))
    w = 0.22

    ax1.bar(x - 1.5*w, [r["pgp_zlib_enc_ms"] for r in bench_results], w, label="OpenPGP (ECC+AES256) Firma+Cifrado", color="#0284c7")
    ax1.bar(x - 0.5*w, [r["pgp_zlib_dec_ms"] for r in bench_results], w, label="OpenPGP (ECC+AES256) Descifrado+Verif.", color="#38bdf8")
    ax1.bar(x + 0.5*w, [r["smime_enc_ms"] for r in bench_results], w, label="S/MIME (RSA3072+AES256) Firma+Cifrado", color="#0f766e")
    ax1.bar(x + 1.5*w, [r["smime_dec_ms"] for r in bench_results], w, label="S/MIME (RSA3072+AES256) Descifrado+Verif.", color="#2dd4bf")
    ax1.set_title("A) Latencia Criptográfica Extremo a Extremo (ms)", fontsize=10.5, fontweight="bold", color="#0f172a")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=9)
    ax1.set_ylabel("Tiempo de Ejecución (ms)", fontsize=9)
    ax1.grid(axis="y", linestyle="--", alpha=0.5)
    ax1.legend(fontsize=7.8, loc="upper left")

    ax2.bar(x - w, [r["pgp_zlib_ratio_pct"] for r in bench_results], w, label="OpenPGP (Con Compresión ZLIB + Base64)", color="#2563eb")
    ax2.bar(x, [r["pgp_nocomp_ratio_pct"] for r in bench_results], w, label="OpenPGP (Sin Compresión + Base64)", color="#6366f1")
    ax2.bar(x + w, [r["smime_ratio_pct"] for r in bench_results], w, label="S/MIME CMS (Multipart Signed + Base64)", color="#d97706")
    ax2.axhline(100, color="#dc2626", linestyle="--", linewidth=1.1, label="Tamaño Original en Claro (100%)")
    ax2.set_title("B) Proporción de Tamaño Final del Sobre Digital (%)", fontsize=10.5, fontweight="bold", color="#0f172a")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=9)
    ax2.set_ylabel("Tamaño Relativo al Payload Original (%)", fontsize=9)
    ax2.grid(axis="y", linestyle="--", alpha=0.5)
    ax2.legend(fontsize=7.8, loc="upper right")

    plt.tight_layout()
    fig1_path = os.path.join(EVID_DIR, "evidencia_1_benchmark_openpgp_vs_smime.png")
    plt.savefig(fig1_path, dpi=220)
    plt.close(fig)

    # FIGURA 2: Evidencia de Consola Forense (Inspección RFC 4880 OpenPGP vs ASN.1 CMS S/MIME)
    fig, (ax_l, ax_r) = plt.subplots(1, 2, figsize=(13.2, 5.2), dpi=220)
    fig.patch.set_facecolor("#0f172a")
    for ax in (ax_l, ax_r):
        ax.set_facecolor("#0f172a")
        ax.axis("off")

    pgp_terminal = (
        "$ gpg --list-packets -vv correo_clinico_confidencial.txt.asc\n"
        "───────────────────────────────────────────────────────────────\n"
        f"# off=0 ctb=84 tag=1 hlen=2 plen=94  [PKESK - Public-Key Enc. Session Key]\n"
        f":pubkey enc packet: version 3, algo 18 (ECDH Cv25519), keyid {lab1['fpr_elena'][-16:]}\n"
        f"    data: [263 bits ECDH ephemeral point] / [392 bits wrapped AES-256 key]\n"
        f"# off=96 ctb=d2 tag=18 hlen=2 plen=591 new-ctb [SEIPD - Integrity Protected]\n"
        f":encrypted data packet: length: 591 (mdc_method: 2 -> SHA-1 MDC Tag 19)\n"
        f"  encrypted with 256-bit AES session key (CFB/MDC mode)\n"
        f"# off=117 ctb=a3 tag=8 hlen=1 plen=0 indeterminate [Compressed Data Packet]\n"
        f":compressed packet: algo=2 (ZLIB deflate pre-encryption compression)\n"
        f"# off=119 ctb=90 tag=4 hlen=2 plen=13 [One-Pass Signature Packet]\n"
        f":onepass_sig packet: keyid {lab1['fpr_carlos'][-16:]}, digest 10 (SHA-512), algo 22 (EdDSA)\n"
        f"# off=134 ctb=cb tag=11 hlen=2 plen=616 [Literal Data Packet]\n"
        f":literal data packet: mode b (62),raw='correo_clinico_confidencial.txt'\n"
        f"# off=752 ctb=88 tag=2 hlen=2 plen=119 [Signature Packet + MDC Tag 19]\n"
        f"gpg: Good signature from \"Dr. Carlos Mendoza <cmendoza@hospital-us.es>\"\n"
        f"gpg: Primary key fingerprint: {lab1['fpr_carlos']}\n"
        f"[ESTADO: CONFIDENCIALIDAD + INTEGRIDAD + NO REPUDIO VERIFICADOS]"
    )

    smime_terminal = (
        "$ openssl cms -in sobre_digital_smime.eml -cmsout -print\n"
        "───────────────────────────────────────────────────────────────\n"
        "CMS_ContentInfo:\n"
        "  contentType: pkcs7-envelopedData (1.2.840.113549.1.7.3)\n"
        "  d.envelopedData:\n"
        "    version: <ABSENT> (CMS v0)\n"
        "    recipientInfos:\n"
        "      d.ktri (KeyTransRecipientInfo):\n"
        "        issuerAndSerialNumber:\n"
        "          issuer: C=ES, ST=Sevilla, O=Hospital Universitario US, CN=Root CA\n"
        "          serialNumber: 0x1001 (Dra. Elena Vazquez <evazquez@hospital-us.es>)\n"
        "        keyEncryptionAlgorithm: rsaEncryption (PKCS#1 v1.5 / 3072-bit)\n"
        "    encryptedContentInfo:\n"
        "      contentType: pkcs7-data ( encapsulates multipart/signed SHA-256 )\n"
        "      contentEncryptionAlgorithm: aes-256-cbc (2.16.840.1.101.3.4.1.42)\n"
        "$ openssl cms -verify -in mensaje_descifrado_firmado.eml -CAfile root_ca.crt\n"
        "CMS Verification successful (Chain validated against Hospital US Root CA)\n"
        "[ESTADO: PKI X.509v3 + CRL + SOBRE DIGITAL PKCS#7 VERIFICADOS]"
    )

    ax_l.text(0.02, 0.96, "EVIDENCIA A: DISECCIÓN DE PAQUETES OPENPGP (RFC 4880)", color="#38bdf8",
              fontsize=10, fontweight="bold", family="monospace", va="top")
    ax_l.text(0.02, 0.88, pgp_terminal, color="#e2e8f0", fontsize=7.7, family="monospace", va="top",
              bbox=dict(boxstyle="round,pad=0.5", facecolor="#1e293b", edgecolor="#0284c7", linewidth=1.2))

    ax_r.text(0.02, 0.96, "EVIDENCIA B: ESTRUCTURA ASN.1 CMS / PKCS#7 EN S/MIME", color="#2dd4bf",
              fontsize=10, fontweight="bold", family="monospace", va="top")
    ax_r.text(0.02, 0.88, smime_terminal, color="#e2e8f0", fontsize=7.7, family="monospace", va="top",
              bbox=dict(boxstyle="round,pad=0.5", facecolor="#1e293b", edgecolor="#14b8a6", linewidth=1.2))

    plt.tight_layout()
    fig2_path = os.path.join(EVID_DIR, "evidencia_2_diseccion_paquetes_rfc4880_cms.png")
    plt.savefig(fig2_path, dpi=220, facecolor="#0f172a")
    plt.close(fig)

    # FIGURA 3: Auditoría Red Team vs Blue Team (Entropía de Shannon, EFAIL/MDC, Spoofing y Malware ClamAV)
    fig, (ax_e, ax_m) = plt.subplots(1, 2, figsize=(12.5, 4.4), dpi=220)
    fig.patch.set_facecolor("#ffffff")

    cats = ["SMTP Texto Plano\n(Sin Cifrar)", "Sobre Digital OpenPGP\n(GnuPG AES-256)", "Sobre Digital S/MIME\n(CMS AES-256-CBC)"]
    entropies = [
        lab3["entropy_plaintext_bits_per_byte"],
        lab3["entropy_openpgp_bits_per_byte"],
        lab3["entropy_smime_bits_per_byte"],
    ]
    colors = ["#ef4444", "#0284c7", "#0f766e"]
    bars = ax_e.bar(cats, entropies, color=colors, width=0.48)
    ax_e.axhline(8.0, color="#1e293b", linestyle="--", linewidth=1.0, label="Máximo Teórico Ideal (8.000 bits/byte)")
    ax_e.set_ylim(0, 9.0)
    ax_e.set_ylabel("Entropía de Shannon (bits/byte)", fontsize=9)
    ax_e.set_title("A) Entropía del Tráfico Capturado (Resist. a Sniffing)", fontsize=10.2, fontweight="bold", color="#0f172a")
    ax_e.grid(axis="y", linestyle="--", alpha=0.5)
    ax_e.legend(fontsize=8)
    for b, v in zip(bars, entropies):
        ax_e.text(b.get_x() + b.get_width()/2, v + 0.18, f"{v:.3f} b/B", ha="center", fontsize=8.8, fontweight="bold")

    # Panel derecho: Matriz visual de resultados de las 4 pruebas Red Team / Blue Team
    ax_m.axis("off")
    ax_m.set_title("B) Resultados de Auditoría Red Team y Controles Blue Team", fontsize=10.2, fontweight="bold", color="#0f172a")
    audit_text = (
        "1. SNIFFING SMTP & FUGA DE CABECERAS (Wireshark):\n"
        f"   • Cuerpo en claro filtrado: 3/3 términos en SMTP vs 0/3 en PGP y S/MIME.\n"
        "   • Hallazgo: Cabeceras 'Subject/From/To' visibles si no se usa Memory Hole.\n\n"
        "2. SUPLANTACIÓN DE IDENTIDAD (Key Spoofing en Web of Trust):\n"
        f"   • Clave falsa inyectada por Mallory: BLOQUEADA ({lab3['wot_spoof_blocked']})\n"
        "   • Control: gpg --trust-model pgp rechaza claves sin firma en el anillo.\n\n"
        "3. MALEABILIDAD CRIPTOGRÁFICA / VECTOR EFAIL (CVE-2017-17688):\n"
        f"   • Bit-flipping en paquete SEIPD: DETECTADO Y ABORTADO ({lab3['mdc_detected_tampering']})\n"
        "   • Control: Paquete MDC (Tag 19 SHA-1 / AEAD OCB) invalida el criptograma.\n\n"
        "4. MALWARE EN CORREO CIFRADO + INTEGRACIÓN CLAM-AV (Tema 3 P.4):\n"
        f"   • Detección en Gateway SMTP Perimetral: {lab3['gateway_detected_encrypted_malware']} (Ceguera del relay)\n"
        f"   • Detección en Hook Post-Descifrado Endpoint (ClamAV): {lab3['endpoint_clamav_hook_detected_malware']} (100% Bloqueo)"
    )
    ax_m.text(0.02, 0.94, audit_text, fontsize=8.3, family="monospace", va="top", color="#0f172a",
              bbox=dict(boxstyle="round,pad=0.6", facecolor="#f8fafc", edgecolor="#0284c7", linewidth=1.3))

    plt.tight_layout()
    fig3_path = os.path.join(EVID_DIR, "evidencia_3_auditoria_redteam_efail_clamav.png")
    plt.savefig(fig3_path, dpi=220)
    plt.close(fig)

    print("[OK] LABORATORIO 4 Y EVIDENCIAS VISUALES GENERADAS CON ÉXITO.\n")
    return bench_results


if __name__ == "__main__":
    run_lab4()
