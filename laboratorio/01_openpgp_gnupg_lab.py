#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
========================================================================================
LABORATORIO 1: CRIPTOGRAFÍA HÍBRIDA, SOBRE DIGITAL Y WEB OF TRUST CON GNUPG (OpenPGP)
Asignatura: Seguridad en Sistemas Informáticos y en Internet (CAI-4)
Equipo: Security Team 3 (Grupo 3) - Kleber Leonardo de Carvalho, Paula Benítez, Luigui Juan Guillermo Ramos
Referencia Teórica: Tema 3 - Confidencialidad de la Información (Partes 1, 2 y 4 - RFC 4880)
========================================================================================
"""

import os
import shutil
import subprocess
import json
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ART_DIR = os.path.join(BASE_DIR, "artefactos", "lab1_openpgp")


def run_cmd(cmd, env=None, check=True):
    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        check=False,
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"Error ejecutando {' '.join(cmd)}:\nSTDERR: {res.stderr}\nSTDOUT: {res.stdout}")
    return res


def make_gpg_env(homedir):
    os.makedirs(homedir, mode=0o700, exist_ok=True)
    env = os.environ.copy()
    env["GNUPGHOME"] = homedir
    env["LC_ALL"] = "C"
    return env


def run_lab1():
    print("=" * 88)
    print("[LAB 1] INICIANDO LABORATORIO PRÁCTICO DE GNUPG (OpenPGP - RFC 4880 / RFC 9580)")
    print("=" * 88)

    if os.path.exists(ART_DIR):
        shutil.rmtree(ART_DIR)
    os.makedirs(ART_DIR, exist_ok=True)

    env_carlos = make_gpg_env(os.path.join(ART_DIR, "keyring_carlos"))
    env_elena = make_gpg_env(os.path.join(ART_DIR, "keyring_elena"))

    # 1. Generación desatendida de pares de claves en GnuPG:
    # Carlos (Emisor): Ed25519 (Firma) + Cv25519 (Cifrado ECDH) + Subclave RSA-3072 comparativa
    # Elena (Receptora): Ed25519 (Firma) + Cv25519 (Cifrado ECDH)
    print("[1/6] Generando anillos de claves asimétricas (ECC Ed25519/Cv25519 y RSA-3072)...")
    t0 = time.perf_counter()
    run_cmd([
        "gpg", "--batch", "--passphrase", "", "--quick-generate-key",
        "Dr. Carlos Mendoza (Direccion Medica) <cmendoza@hospital-us.es>",
        "ed25519", "cert,sign", "1y"
    ], env=env_carlos)

    # Obtener fingerprint de Carlos
    fpr_carlos_out = run_cmd(["gpg", "--with-colons", "--fingerprint", "cmendoza@hospital-us.es"], env=env_carlos).stdout
    fpr_carlos = [line.split(":")[9] for line in fpr_carlos_out.splitlines() if line.startswith("fpr:")][0]
    run_cmd([
        "gpg", "--batch", "--passphrase", "", "--quick-add-key",
        fpr_carlos, "cv25519", "encr", "1y"
    ], env=env_carlos)
    t_ecc_gen = (time.perf_counter() - t0) * 1000.0

    # Generación de clave de Elena (Receptora)
    run_cmd([
        "gpg", "--batch", "--passphrase", "", "--quick-generate-key",
        "Dra. Elena Vazquez (Laboratorio Genetica) <evazquez@hospital-us.es>",
        "ed25519", "cert,sign", "1y"
    ], env=env_elena)
    fpr_elena_out = run_cmd(["gpg", "--with-colons", "--fingerprint", "evazquez@hospital-us.es"], env=env_elena).stdout
    fpr_elena = [line.split(":")[9] for line in fpr_elena_out.splitlines() if line.startswith("fpr:")][0]
    run_cmd([
        "gpg", "--batch", "--passphrase", "", "--quick-add-key",
        fpr_elena, "cv25519", "encr", "1y"
    ], env=env_elena)

    # También generamos un par RSA-3072 para comparar empíricamente con ECC (Tema 3 Parte 2)
    t0_rsa = time.perf_counter()
    run_cmd([
        "gpg", "--batch", "--passphrase", "", "--quick-generate-key",
        "Archivo Historico RSA <archivo-rsa@hospital-us.es>",
        "rsa3072", "cert,sign,encr", "1y"
    ], env=env_carlos)
    t_rsa_gen = (time.perf_counter() - t0_rsa) * 1000.0

    print(f"      -> Fingerprint Carlos (Emisor):   {fpr_carlos}")
    print(f"      -> Fingerprint Elena (Receptora): {fpr_elena}")
    print(f"      -> Tiempo gen. ECC (Ed25519/Cv25519): {t_ecc_gen:.2f} ms vs RSA-3072: {t_rsa_gen:.2f} ms")

    # 2. Exportación e intercambio de claves públicas y establecimiento de Web of Trust
    print("[2/6] Exportando claves públicas ASCII-Armored y estableciendo Red de Confianza (Web of Trust)...")
    carlos_pub = os.path.join(ART_DIR, "carlos_pubkey.asc")
    elena_pub = os.path.join(ART_DIR, "elena_pubkey.asc")

    run_cmd(["gpg", "--armor", "--export", "-o", carlos_pub, fpr_carlos], env=env_carlos)
    run_cmd(["gpg", "--armor", "--export", "-o", elena_pub, fpr_elena], env=env_elena)

    # Intercambio cruzado e importación
    run_cmd(["gpg", "--import", elena_pub], env=env_carlos)
    run_cmd(["gpg", "--import", carlos_pub], env=env_elena)

    # Firma mutua de claves en la Web of Trust (Tema 3 Parte 4: confianza descentralizada)
    run_cmd(["gpg", "--batch", "--yes", "--passphrase", "", "--quick-sign-key", fpr_elena], env=env_carlos)
    run_cmd(["gpg", "--batch", "--yes", "--passphrase", "", "--quick-sign-key", fpr_carlos], env=env_elena)

    wot_check = run_cmd(["gpg", "--list-sigs", fpr_carlos], env=env_elena).stdout

    # 3. Creación del documento clínico confidencial y construcción del Sobre Digital OpenPGP
    print("[3/6] Construyendo Sobre Digital OpenPGP (Compresión ZLIB + Firma SHA-512 + Cifrado AES-256 + ECDH)...")
    msg_path = os.path.join(ART_DIR, "correo_clinico_confidencial.txt")
    with open(msg_path, "w", encoding="utf-8") as f:
        f.write(
            "From: Dr. Carlos Mendoza <cmendoza@hospital-us.es>\n"
            "To: Dra. Elena Vazquez <evazquez@hospital-us.es>\n"
            "Subject: [CONFIDENCIAL-HIS] Resultados Biopsia Molecular Paciente ID-99482\n"
            "Date: Fri, 20 Nov 2026 10:15:00 +0100\n"
            "Content-Type: text/plain; charset=UTF-8\n\n"
            "Estimada Dra. Vázquez,\n\n"
            "Adjunto el dictamen genómico confidencial protegido conforme al Art. 18 CE y RGPD:\n"
            "- Paciente: EXP-2026-99482 (Unidad de Oncología Molecular)\n"
            "- Marcador detectado: Mutación EGFR Exón 19 (Sensibilidad alta a inhibidores tirosina quinasa)\n"
            "- Código de Integridad Muestra: SHA256:8f9d2a7b4c1e0a3f5d6b7c8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a\n\n"
            "Este correo viaja comprimido, firmado digitalmente (No Repudio) y cifrado con clave de sesión AES-256.\n"
            "Atentamente,\nDr. Carlos Mendoza - Dirección Médica.\n"
        )

    pgp_envelope_path = os.path.join(ART_DIR, "correo_clinico_confidencial.txt.asc")
    t0_enc = time.perf_counter()
    run_cmd([
        "gpg", "--batch", "--yes", "--armor",
        "--sign", "--encrypt",
        "--local-user", fpr_carlos,
        "--recipient", fpr_elena,
        "--cipher-algo", "AES256",
        "--digest-algo", "SHA512",
        "--compress-algo", "ZLIB",
        "-o", pgp_envelope_path,
        msg_path
    ], env=env_carlos)
    t_enc = (time.perf_counter() - t0_enc) * 1000.0

    # 4. Disección forense de paquetes RFC 4880 con --list-packets
    print("[4/6] Inspeccionando estructura interna de paquetes RFC 4880 (PKESK, SEIPD, One-Pass-Sig, Compressed, MDC)...")
    packets_res = run_cmd([
        "gpg", "--batch", "--list-packets", "-vv", pgp_envelope_path
    ], env=env_elena)
    packets_dump = packets_res.stdout + "\n" + packets_res.stderr
    with open(os.path.join(ART_DIR, "rfc4880_packets_dump.txt"), "w", encoding="utf-8") as f:
        f.write(packets_dump)

    # 5. Descifrado y verificación criptográfica de firma en el receptor (Elena)
    print("[5/6] Descifrando Sobre Digital y verificando autenticidad e integridad en el receptor...")
    dec_path = os.path.join(ART_DIR, "correo_descifrado_elena.txt")
    t0_dec = time.perf_counter()
    dec_res = run_cmd([
        "gpg", "--batch", "--yes", "--decrypt",
        "-o", dec_path,
        pgp_envelope_path
    ], env=env_elena)
    t_dec = (time.perf_counter() - t0_dec) * 1000.0
    verify_log = dec_res.stdout + "\n" + dec_res.stderr
    with open(os.path.join(ART_DIR, "verificacion_elena.log"), "w", encoding="utf-8") as f:
        f.write(verify_log)

    # Comprobar igualdad bit a bit del mensaje original y descifrado
    with open(msg_path, "rb") as f1, open(dec_path, "rb") as f2:
        integrity_ok = (f1.read() == f2.read())

    # 6. Gestión de incidentes: Revocación de clave comprometida (Tema 3 Parte 2: pérdida/compromiso de clave)
    print("[6/6] Simulando compromiso de clave privada y emitiendo Certificado de Revocación OpenPGP...")
    rev_cert_path = os.path.join(ART_DIR, "carlos_revocation_cert.asc")
    # En GnuPG 2.4 se crea automáticamente un certificado de revocación en openpgp-revocs.d/<FPR>.rev
    auto_rev = os.path.join(ART_DIR, "keyring_carlos", "openpgp-revocs.d", f"{fpr_carlos}.rev")
    with open(auto_rev, "r", encoding="utf-8") as f:
        rev_content = f.read()
    # Quitar el ":" delante de "-----BEGIN PGP PUBLIC KEY BLOCK-----" que GnuPG pone por seguridad contra importación accidental
    rev_content_active = rev_content.replace(":-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----BEGIN PGP PUBLIC KEY BLOCK-----")
    with open(rev_cert_path, "w", encoding="utf-8") as f:
        f.write(rev_content_active)

    # Importamos el certificado de revocación en un anillo de verificación post-incidente
    env_post_rev = make_gpg_env(os.path.join(ART_DIR, "keyring_post_revocacion"))
    run_cmd(["gpg", "--import", carlos_pub], env=env_post_rev)
    run_cmd(["gpg", "--import", rev_cert_path], env=env_post_rev)
    rev_status = run_cmd(["gpg", "--list-keys", "--with-colons", fpr_carlos], env=env_post_rev).stdout
    is_revoked = any(line.startswith("pub:r:") for line in rev_status.splitlines())

    print(f"      -> Integridad extremo a extremo verificada: {integrity_ok}")
    print(f"      -> Estado de clave tras importar certificado de revocación (pub:r:): Revocada={is_revoked}")

    summary = {
        "fpr_carlos": fpr_carlos,
        "fpr_elena": fpr_elena,
        "t_ecc_gen_ms": round(t_ecc_gen, 2),
        "t_rsa_gen_ms": round(t_rsa_gen, 2),
        "t_encrypt_sign_ms": round(t_enc, 2),
        "t_decrypt_verify_ms": round(t_dec, 2),
        "plaintext_size_bytes": os.path.getsize(msg_path),
        "openpgp_armor_size_bytes": os.path.getsize(pgp_envelope_path),
        "integrity_verified": integrity_ok,
        "revocation_verified": is_revoked,
        "wot_signature_output": wot_check.strip(),
        "verify_stderr_excerpt": dec_res.stderr.strip(),
        "packets_excerpt": "\n".join(packets_dump.splitlines()[:28]),
    }

    with open(os.path.join(ART_DIR, "lab1_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print("[OK] LABORATORIO 1 (OpenPGP / GnuPG) COMPLETADO CON ÉXITO.\n")
    return summary


if __name__ == "__main__":
    run_lab1()
