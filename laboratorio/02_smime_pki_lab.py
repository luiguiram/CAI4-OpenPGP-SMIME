#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
========================================================================================
LABORATORIO 2: INFRAESTRUCTURA PKI X.509v3, SOBRE DIGITAL PKCS#7/CMS Y S/MIME CORPORATIVO
Asignatura: Seguridad en Sistemas Informáticos y en Internet (CAI-4)
Equipo: Security Team 3 (Grupo 3) - Kleber Leonardo de Carvalho, Paula Benítez, Luigui Juan Guillermo Ramos
Referencia Teórica: Tema 3 - Confidencialidad de la Información (Parte 3 PKI X.509 y Parte 4 S/MIME)
========================================================================================
"""

import os
import shutil
import subprocess
import json
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ART_DIR = os.path.join(BASE_DIR, "artefactos", "lab2_smime")


def run_cmd(cmd, check=True):
    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"Error ejecutando {' '.join(cmd)}:\nSTDERR: {res.stderr}\nSTDOUT: {res.stdout}")
    return res


def run_lab2():
    print("=" * 88)
    print("[LAB 2] INICIANDO LABORATORIO PRÁCTICO DE S/MIME Y PKI X.509v3 (PKCS#7 / CMS)")
    print("=" * 88)

    if os.path.exists(ART_DIR):
        shutil.rmtree(ART_DIR)
    os.makedirs(ART_DIR, exist_ok=True)
    ca_dir = os.path.join(ART_DIR, "ca_db")
    os.makedirs(os.path.join(ca_dir, "newcerts"), exist_ok=True)
    with open(os.path.join(ca_dir, "index.txt"), "w", encoding="utf-8") as f:
        f.write("")
    with open(os.path.join(ca_dir, "serial"), "w", encoding="utf-8") as f:
        f.write("1000\n")
    with open(os.path.join(ca_dir, "crlnumber"), "w", encoding="utf-8") as f:
        f.write("01\n")

    openssl_cnf = os.path.join(ART_DIR, "openssl_smime.cnf")
    with open(openssl_cnf, "w", encoding="utf-8") as f:
        f.write(f"""
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = {ca_dir}
database          = $dir/index.txt
new_certs_dir     = $dir/newcerts
certificate       = {ART_DIR}/root_ca.crt
serial            = $dir/serial
crlnumber         = $dir/crlnumber
private_key       = {ART_DIR}/root_ca.key
default_days      = 365
default_crl_days  = 30
default_md        = sha256
preserve          = no
policy            = policy_Loose
copy_extensions   = copy

[ policy_Loose ]
countryName             = optional
stateOrProvinceName     = optional
organizationName        = optional
organizationalUnitName  = optional
commonName              = supplied
emailAddress            = supplied

[ req ]
distinguished_name = req_distinguished_name
x509_extensions = v3_ca
prompt = no

[ req_distinguished_name ]
C = ES
ST = Sevilla
O = Hospital Universitario US
CN = Hospital US Corporate Root CA

[ v3_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true
keyUsage = critical, digitalSignature, cRLSign, keyCertSign

[ smime_ext ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
extendedKeyUsage = emailProtection
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
""")

    # 1. Creación de la Autoridad de Certificación Raíz (Root CA) y certificados S/MIME X.509v3
    print("[1/5] Desplegando Jerarquía PKI X.509v3 (Root CA Hospitalaria y Certificados S/MIME)...")
    t0 = time.perf_counter()
    ca_key = os.path.join(ART_DIR, "root_ca.key")
    ca_crt = os.path.join(ART_DIR, "root_ca.crt")
    run_cmd(["openssl", "genrsa", "-out", ca_key, "3072"])
    run_cmd([
        "openssl", "req", "-new", "-x509", "-days", "3650",
        "-key", ca_key, "-out", ca_crt, "-config", openssl_cnf
    ])

    def issue_smime_cert(name, cn, email):
        key_p = os.path.join(ART_DIR, f"{name}.key")
        csr_p = os.path.join(ART_DIR, f"{name}.csr")
        crt_p = os.path.join(ART_DIR, f"{name}.crt")
        run_cmd(["openssl", "genrsa", "-out", key_p, "3072"])
        run_cmd([
            "openssl", "req", "-new", "-key", key_p, "-out", csr_p,
            "-subj", f"/C=ES/ST=Sevilla/O=Hospital Universitario US/OU=Seguridad Clinica/CN={cn}/emailAddress={email}"
        ])
        run_cmd([
            "openssl", "ca", "-batch", "-config", openssl_cnf,
            "-extensions", "smime_ext", "-in", csr_p, "-out", crt_p
        ])
        return key_p, crt_p

    carlos_key, carlos_crt = issue_smime_cert("carlos", "Dr. Carlos Mendoza", "cmendoza@hospital-us.es")
    elena_key, elena_crt = issue_smime_cert("elena", "Dra. Elena Vazquez", "evazquez@hospital-us.es")
    t_pki = (time.perf_counter() - t0) * 1000.0
    print(f"      -> Jerarquía PKI X.509v3 y certificados S/MIME emitidos en {t_pki:.2f} ms")

    # 2. Creación del mensaje MIME y Firma Digital S/MIME (multipart/signed - No Repudio) + Sobre Digital PKCS#7/CMS
    print("[2/5] Firmando digitalmente (SHA-256) y cifrando en Sobre Digital S/MIME CMS (AES-256-CBC)...")
    msg_path = os.path.join(ART_DIR, "mensaje_smime_original.txt")
    with open(msg_path, "w", encoding="utf-8") as f:
        f.write(
            "Content-Type: text/plain; charset=UTF-8\r\n"
            "From: Dr. Carlos Mendoza <cmendoza@hospital-us.es>\r\n"
            "To: Dra. Elena Vazquez <evazquez@hospital-us.es>\r\n"
            "Subject: [S/MIME-CORPORATIVO] Autorizacion Quirurgica y Prescripcion Electronica\r\n\r\n"
            "Estimada Dra. Vázquez,\r\n\r\n"
            "Por medio del presente mensaje protegido bajo estándar industrial S/MIME (CMS/PKCS#7),\r\n"
            "con certificado X.509v3 emitido por la Autoridad de Certificación del Hospital Universitario,\r\n"
            "se autoriza el protocolo de inmunoterapia personalizada para el expediente EXP-2026-99482.\r\n\r\n"
            "Firmado digitalmente con garantía de Integridad, Autenticación y No Repudio.\r\n"
            "Dr. Carlos Mendoza (Colegiado N.º 41-09823).\r\n"
        )

    signed_mime = os.path.join(ART_DIR, "mensaje_firmado.eml")
    enveloped_mime = os.path.join(ART_DIR, "sobre_digital_smime.eml")

    t0_enc = time.perf_counter()
    # Paso 1: Firma digital S/MIME (multipart/signed con SHA-256)
    run_cmd([
        "openssl", "cms", "-sign",
        "-in", msg_path,
        "-signer", carlos_crt,
        "-inkey", carlos_key,
        "-out", signed_mime,
        "-md", "sha256"
    ])
    # Paso 2: Cifrado del mensaje firmado en Sobre Digital CMS (EnvelopedData con AES-256-CBC)
    run_cmd([
        "openssl", "cms", "-encrypt",
        "-AES-256-CBC",
        "-in", signed_mime,
        "-out", enveloped_mime,
        elena_crt
    ])
    t_enc = (time.perf_counter() - t0_enc) * 1000.0

    # 3. Inspección estructural ASN.1 del contenedor CMS/PKCS#7
    print("[3/5] Extrayendo estructura ASN.1 del Sobre Digital PKCS#7/CMS (EnvelopedData & SignedData)...")
    cms_structure = run_cmd([
        "openssl", "cms", "-in", enveloped_mime, "-cmsout", "-print"
    ]).stdout
    with open(os.path.join(ART_DIR, "cms_asn1_structure.txt"), "w", encoding="utf-8") as f:
        f.write(cms_structure)

    # 4. Descifrado del Sobre Digital por la receptora (Elena) y verificación contra la Root CA
    print("[4/5] Descifrando Sobre Digital con clave privada de Elena y validando firma contra Root CA...")
    dec_signed_mime = os.path.join(ART_DIR, "mensaje_descifrado_firmado.eml")
    verified_output = os.path.join(ART_DIR, "mensaje_verificado_final.txt")

    t0_dec = time.perf_counter()
    run_cmd([
        "openssl", "cms", "-decrypt",
        "-in", enveloped_mime,
        "-recip", elena_crt,
        "-inkey", elena_key,
        "-out", dec_signed_mime
    ])
    verify_res = run_cmd([
        "openssl", "cms", "-verify",
        "-in", dec_signed_mime,
        "-CAfile", ca_crt,
        "-out", verified_output
    ])
    t_dec = (time.perf_counter() - t0_dec) * 1000.0

    with open(msg_path, "rb") as f1, open(verified_output, "rb") as f2:
        integrity_ok = (f1.read() == f2.read())

    # 5. Revocación corporativa X.509 mediante CRL (Certificate Revocation List)
    print("[5/5] Revocando certificado X.509 de Carlos en la CA y verificando rechazo inmediato por CRL...")
    crl_path = os.path.join(ART_DIR, "hospital_root.crl")
    run_cmd(["openssl", "ca", "-config", openssl_cnf, "-revoke", carlos_crt])
    run_cmd(["openssl", "ca", "-config", openssl_cnf, "-gencrl", "-out", crl_path])

    # Concatenar CA + CRL para verificación con -crl_check
    ca_plus_crl = os.path.join(ART_DIR, "ca_with_crl.pem")
    with open(ca_crt, "r", encoding="utf-8") as fca, open(crl_path, "r", encoding="utf-8") as fcrl, open(ca_plus_crl, "w", encoding="utf-8") as fout:
        fout.write(fca.read() + "\n" + fcrl.read())

    crl_verify_res = run_cmd([
        "openssl", "cms", "-verify", "-crl_check",
        "-in", dec_signed_mime,
        "-CAfile", ca_plus_crl
    ], check=False)

    revocation_blocked = (crl_verify_res.returncode != 0 and "certificate revoked" in crl_verify_res.stderr.lower())

    print(f"      -> Verificación S/MIME previa a revocación: {verify_res.stderr.strip()}")
    print(f"      -> Bloqueo tras revocación por CRL X.509:   {revocation_blocked} ({crl_verify_res.stderr.strip().splitlines()[-1]})")

    summary = {
        "t_pki_setup_ms": round(t_pki, 2),
        "t_sign_encrypt_ms": round(t_enc, 2),
        "t_decrypt_verify_ms": round(t_dec, 2),
        "plaintext_size_bytes": os.path.getsize(msg_path),
        "signed_mime_size_bytes": os.path.getsize(signed_mime),
        "enveloped_mime_size_bytes": os.path.getsize(enveloped_mime),
        "integrity_verified": integrity_ok,
        "crl_revocation_blocked": revocation_blocked,
        "crl_error_message": crl_verify_res.stderr.strip(),
        "cms_asn1_excerpt": "\n".join(cms_structure.splitlines()[:28]),
    }

    with open(os.path.join(ART_DIR, "lab2_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print("[OK] LABORATORIO 2 (S/MIME & PKI X.509v3) COMPLETADO CON ÉXITO.\n")
    return summary


if __name__ == "__main__":
    run_lab2()
