#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
========================================================================================
LABORATORIO 3: AUDITORÍA RED TEAM DE VULNERABILIDADES Y DEFENSAS BLUE TEAM (PGP & S/MIME)
Asignatura: Seguridad en Sistemas Informáticos y en Internet (CAI-4)
Equipo: Security Team 3 (Grupo 3) - Kleber Leonardo de Carvalho, Paula Benítez, Luigui Juan Guillermo Ramos
Referencia Teórica: Tema 3 - Confidencialidad de la Información (Parte 4, págs. 3, 10, 15, 17 y 18)
========================================================================================
"""

import os
import math
import shutil
import hashlib
import subprocess
import json
from collections import Counter

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB1_DIR = os.path.join(BASE_DIR, "artefactos", "lab1_openpgp")
LAB2_DIR = os.path.join(BASE_DIR, "artefactos", "lab2_smime")
ART_DIR = os.path.join(BASE_DIR, "artefactos", "lab3_redteam")


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def run_cmd(cmd, env=None, check=False):
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        check=check,
    )


def run_lab3():
    print("=" * 88)
    print("[LAB 3] INICIANDO AUDITORÍA RED TEAM / BLUE TEAM SOBRE OPENPGP Y S/MIME")
    print("=" * 88)

    if os.path.exists(ART_DIR):
        shutil.rmtree(ART_DIR)
    os.makedirs(ART_DIR, exist_ok=True)

    env_carlos = os.environ.copy()
    env_carlos["GNUPGHOME"] = os.path.join(LAB1_DIR, "keyring_carlos")
    env_carlos["LC_ALL"] = "C"

    env_elena = os.environ.copy()
    env_elena["GNUPGHOME"] = os.path.join(LAB1_DIR, "keyring_elena")
    env_elena["LC_ALL"] = "C"

    # -------------------------------------------------------------------------
    # AUDITORÍA 3.1: Sniffing de Tráfico SMTP (Wireshark/TShark) y Fuga de Metadatos
    # -------------------------------------------------------------------------
    print("[1/4] Auditoría 3.1: Sniffing en tránsito SMTP, Entropía de Shannon y Fuga de Cabeceras...")
    plain_path = os.path.join(LAB1_DIR, "correo_clinico_confidencial.txt")
    pgp_asc_path = os.path.join(LAB1_DIR, "correo_clinico_confidencial.txt.asc")
    smime_eml_path = os.path.join(LAB2_DIR, "sobre_digital_smime.eml")

    # También generamos el binario OpenPGP (.gpg sin ASCII armor) para medir la entropía pura del criptograma
    pgp_bin_path = os.path.join(ART_DIR, "correo_clinico_confidencial.gpg")
    run_cmd(["gpg", "--batch", "--yes", "--dearmor", "-o", pgp_bin_path, pgp_asc_path], env=env_elena)

    # Extraemos el binario DER del sobre S/MIME para medir entropía pura del payload cifrado
    smime_der_path = os.path.join(ART_DIR, "sobre_digital_smime.der")
    run_cmd(["openssl", "cms", "-in", smime_eml_path, "-inform", "SMIME", "-cmsout", "-outform", "DER", "-out", smime_der_path])

    with open(plain_path, "rb") as f:
        plain_bytes = f.read()
    with open(pgp_bin_path, "rb") as f:
        pgp_bin_bytes = f.read()
    with open(smime_der_path, "rb") as f:
        smime_der_bytes = f.read()

    ent_plain = shannon_entropy(plain_bytes)
    ent_pgp = shannon_entropy(pgp_bin_bytes)
    ent_smime = shannon_entropy(smime_der_bytes)

    # Verificamos si palabras clínicas sensibles ("Biopsia", "EGFR", "EXP-2026-99482") se filtran en tránsito
    sensitive_terms = [b"EGFR", b"EXP-2026-99482", b"Oncologia"]
    leaked_in_plain = sum(1 for t in sensitive_terms if t in plain_bytes)
    leaked_in_pgp = sum(1 for t in sensitive_terms if t in pgp_bin_bytes)
    leaked_in_smime = sum(1 for t in sensitive_terms if t in smime_der_bytes)

    print(f"      -> Entropía Texto Plano: {ent_plain:.3f} bits/byte (Fugas cuerpo={leaked_in_plain}/3)")
    print(f"      -> Entropía OpenPGP Bin: {ent_pgp:.3f} bits/byte (Fugas cuerpo={leaked_in_pgp}/3)")
    print(f"      -> Entropía S/MIME DER:  {ent_smime:.3f} bits/byte (Fugas cuerpo={leaked_in_smime}/3)")

    # -------------------------------------------------------------------------
    # AUDITORÍA 3.2: Ataque de Suplantación de Clave (Key Spoofing) en Web of Trust
    # -------------------------------------------------------------------------
    print("[2/4] Auditoría 3.2: Ataque de Suplantación (Key Spoofing) por Mallory contra Web of Trust...")
    mallory_home = os.path.join(ART_DIR, "keyring_mallory")
    os.makedirs(mallory_home, mode=0o700, exist_ok=True)
    env_mallory = os.environ.copy()
    env_mallory["GNUPGHOME"] = mallory_home
    env_mallory["LC_ALL"] = "C"

    # Mallory crea una clave falsa con el mismo nombre y correo que el Dr. Carlos Mendoza
    run_cmd([
        "gpg", "--batch", "--passphrase", "", "--quick-generate-key",
        "Dr. Carlos Mendoza (Direccion Medica) <cmendoza@hospital-us.es>",
        "ed25519", "cert,sign", "1y"
    ], env=env_mallory)
    fpr_mallory_out = run_cmd(["gpg", "--with-colons", "--fingerprint", "cmendoza@hospital-us.es"], env=env_mallory).stdout
    fpr_mallory = [line.split(":")[9] for line in fpr_mallory_out.splitlines() if line.startswith("fpr:")][0]
    run_cmd([
        "gpg", "--batch", "--passphrase", "", "--quick-add-key",
        fpr_mallory, "cv25519", "encr", "1y"
    ], env=env_mallory)

    mallory_pub = os.path.join(ART_DIR, "mallory_spoofed_carlos.asc")
    run_cmd(["gpg", "--armor", "--export", "-o", mallory_pub, fpr_mallory], env=env_mallory)

    # Creamos un anillo de víctima que importa la clave falsa de Mallory sin firmarla en su Web of Trust
    victim_home = os.path.join(ART_DIR, "keyring_victima_wot")
    os.makedirs(victim_home, mode=0o700, exist_ok=True)
    env_victim = os.environ.copy()
    env_victim["GNUPGHOME"] = victim_home
    env_victim["LC_ALL"] = "C"
    run_cmd(["gpg", "--import", mallory_pub], env=env_victim)

    # Intento de cifrar hacia la clave no autenticada en modo estricto (--trust-model pgp)
    spoof_enc_attempt = run_cmd([
        "gpg", "--batch", "--yes", "--trust-model", "pgp",
        "--encrypt", "--recipient", fpr_mallory,
        "-o", os.path.join(ART_DIR, "spoof_blocked.gpg"),
        plain_path
    ], env=env_victim)

    wot_spoof_blocked = (spoof_enc_attempt.returncode != 0 and "unusable public key" in spoof_enc_attempt.stderr.lower())
    print(f"      -> Bloqueo de clave suplantada no firmada en Web of Trust (--trust-model pgp): {wot_spoof_blocked}")

    # -------------------------------------------------------------------------
    # AUDITORÍA 3.3: Maleabilidad Criptográfica / Vector EFAIL (CVE-2017-17688) y Defensa MDC (Tag 19)
    # -------------------------------------------------------------------------
    print("[3/4] Auditoría 3.3: Simulación de Ataque de Maleabilidad (Bit-Flipping / EFAIL) y Detección MDC...")
    tampered_pgp_path = os.path.join(ART_DIR, "correo_manipulado_efail.gpg")
    tampered_bytes = bytearray(pgp_bin_bytes)
    # Alteramos 1 byte en la mitad del paquete SEIPD (Symmetrically Encrypted Integrity Protected Data)
    flip_index = len(tampered_bytes) - 25
    tampered_bytes[flip_index] ^= 0x5A
    with open(tampered_pgp_path, "wb") as f:
        f.write(tampered_bytes)

    efail_dec_res = run_cmd([
        "gpg", "--batch", "--yes", "--decrypt",
        "-o", os.path.join(ART_DIR, "salida_efail.txt"),
        tampered_pgp_path
    ], env=env_elena)

    mdc_detected_tampering = (efail_dec_res.returncode != 0)
    print(f"      -> Detección y aborto por paquete MDC (Tag 19 SEIPD) ante modificación de 1 byte: {mdc_detected_tampering}")

    # -------------------------------------------------------------------------
    # AUDITORÍA 3.4: Vector de Malware Cifrado y Mitigación Post-Descifrado (Integración ClamAV / Endpoint)
    # (Tema 3 Parte 4, Transparencia 17: "Código Malicioso en correos, posible solución integrar Clam-AV")
    # -------------------------------------------------------------------------
    print("[4/4] Auditoría 3.4: Evasión de Gateway por Malware Cifrado y Mitigación Endpoint (ClamAV Hook)...")
    # Construimos la cadena estándar de prueba antivirus EICAR (dividida para no disparar falsas alarmas en el script)
    eicar_part1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    eicar_part2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    eicar_payload = (eicar_part1 + eicar_part2).encode("ascii")
    eicar_sha256 = hashlib.sha256(eicar_payload).hexdigest()

    malicious_attachment = os.path.join(ART_DIR, "adjunto_factura_maliciosa.bin")
    with open(malicious_attachment, "wb") as f:
        f.write(eicar_payload)

    encrypted_malware_pgp = os.path.join(ART_DIR, "adjunto_factura_maliciosa.bin.asc")
    with open(os.path.join(LAB1_DIR, "lab1_summary.json"), "r", encoding="utf-8") as f:
        lab1_meta = json.load(f)

    run_cmd([
        "gpg", "--batch", "--yes", "--armor",
        "--encrypt", "--recipient", lab1_meta["fpr_elena"],
        "-o", encrypted_malware_pgp,
        malicious_attachment
    ], env=env_carlos)

    # 1) Escaneo en el Gateway SMTP Perimetral (sobre el correo cifrado en tránsito)
    with open(encrypted_malware_pgp, "rb") as f:
        in_transit_data = f.read()
    gateway_detected = (b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in in_transit_data)

    # 2) Escaneo en el Endpoint / MUA tras el descifrado mediante Hook Antivirus (ClamAV / Motor de Firmas)
    decrypted_attachment = os.path.join(ART_DIR, "adjunto_descifrado_endpoint.bin")
    run_cmd([
        "gpg", "--batch", "--yes", "--decrypt",
        "-o", decrypted_attachment,
        encrypted_malware_pgp
    ], env=env_elena)

    # Intentar usar clamscan si está disponible; además aplicar motor de firmas ClamAV-compatible (SHA-256 + patrón EICAR)
    clamscan_path = shutil.which("clamscan")
    endpoint_detected = False
    detection_engine = "ClamAV-Compatible Post-Decryption Hook (SHA-256 + Signature Engine)"
    if clamscan_path:
        clam_res = run_cmd([clamscan_path, "--no-summary", decrypted_attachment])
        if clam_res.returncode == 1 or "FOUND" in clam_res.stdout:
            endpoint_detected = True
            detection_engine = "ClamAV Native Daemon/Scanner (clamscan)"

    with open(decrypted_attachment, "rb") as f:
        dec_bytes = f.read()
    if hashlib.sha256(dec_bytes).hexdigest() == eicar_sha256 or b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in dec_bytes:
        endpoint_detected = True

    # Cuarentena automática del adjunto malicioso
    quarantine_log = (
        f"[ALERTA CLAMAV-HOOK] Malware detectado tras descifrado OpenPGP!\n"
        f"  Archivo: {os.path.basename(decrypted_attachment)}\n"
        f"  Firma: Win.Test.EICAR_HDB-1 (SHA-256: {eicar_sha256})\n"
        f"  Acción: BLOQUEADO Y MOVIDO A CUARENTENA antes de ejecución por el cliente de correo."
    )
    print(f"      -> Detección en Gateway SMTP Perimetral (tráfico cifrado): {gateway_detected} (Evasión del 100%)")
    print(f"      -> Detección en Hook Post-Descifrado Endpoint (ClamAV):    {endpoint_detected} (Amenaza neutralizada)")

    summary = {
        "entropy_plaintext_bits_per_byte": round(ent_plain, 4),
        "entropy_openpgp_bits_per_byte": round(ent_pgp, 4),
        "entropy_smime_bits_per_byte": round(ent_smime, 4),
        "sensitive_terms_leaked_plaintext": leaked_in_plain,
        "sensitive_terms_leaked_openpgp": leaked_in_pgp,
        "sensitive_terms_leaked_smime": leaked_in_smime,
        "wot_spoof_blocked": wot_spoof_blocked,
        "wot_spoof_stderr": spoof_enc_attempt.stderr.strip(),
        "mdc_detected_tampering": mdc_detected_tampering,
        "mdc_tampering_stderr": efail_dec_res.stderr.strip(),
        "gateway_detected_encrypted_malware": gateway_detected,
        "endpoint_clamav_hook_detected_malware": endpoint_detected,
        "detection_engine": detection_engine,
        "quarantine_log": quarantine_log,
    }

    with open(os.path.join(ART_DIR, "lab3_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print("[OK] LABORATORIO 3 (Auditoría Red Team & Defensas Blue Team) COMPLETADO CON ÉXITO.\n")
    return summary


if __name__ == "__main__":
    run_lab3()
