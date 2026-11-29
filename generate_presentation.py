#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
========================================================================================
GENERADOR DE PRESENTACIÓN OFICIAL (16:9 WIDESCREEN HTML + PDF) - CAI 4
Equipo: Security Team 3 (Grupo 3) - Kleber Leonardo de Carvalho, Paula Benítez, Luigui Juan Guillermo Ramos
Asignatura: Seguridad en Sistemas Informáticos y en Internet (Curso 2026/2027)
========================================================================================
"""

import os
import re
import subprocess

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HTML_OUT = os.path.join(BASE_DIR, "ST-3-CAI4-Presentacion.html")
PDF_OUT = os.path.join(BASE_DIR, "ST-3-CAI4-Presentacion.pdf")


def build_presentation():
    evid_dir = f"file://{BASE_DIR}/evidencias"
    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Presentación CAI-4 — Security Team 3 (GnuPG/OpenPGP vs. S/MIME)</title>
<style>
  @page {{
    size: 297mm 167.0625mm;
    margin: 0;
  }}
  * {{
    box-sizing: border-box;
    margin: 0;
    padding: 0;
  }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
    background-color: #0f172a;
    color: #1e293b;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }}
  .slide {{
    width: 297mm;
    height: 167.0625mm;
    page-break-after: always;
    break-after: page;
    position: relative;
    overflow: hidden;
    background: #f8fafc;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }}
  .slide-cover {{
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 55%, #0369a1 100%);
    color: #f8fafc;
    justify-content: center;
    padding: 18mm 22mm;
  }}
  .topbar {{
    background: #0f172a;
    color: #f8fafc;
    padding: 4.5mm 10mm;
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 3px solid #0284c7;
  }}
  .topbar-title {{
    font-size: 14pt;
    font-weight: 700;
    color: #ffffff;
  }}
  .topbar-meta {{
    display: flex;
    gap: 10px;
    align-items: center;
  }}
  .badge {{
    background: #0284c7;
    color: #ffffff;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 8.5pt;
    font-weight: 600;
  }}
  .badge-time {{
    background: #0f766e;
    color: #ffffff;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 8.5pt;
    font-weight: 600;
  }}
  .content {{
    flex: 1;
    padding: 6mm 10mm;
    display: flex;
    flex-direction: column;
    gap: 4.5mm;
    overflow: hidden;
  }}
  .footer {{
    background: #e2e8f0;
    color: #475569;
    padding: 2.5mm 10mm;
    font-size: 8.2pt;
    display: flex;
    justify-content: space-between;
    border-top: 1px solid #cbd5e1;
  }}
  .grid-2 {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 5mm;
    flex: 1;
    align-items: stretch;
  }}
  .grid-3 {{
    display: grid;
    grid-template-columns: 1fr 1fr 1fr;
    gap: 4.5mm;
    flex: 1;
    align-items: stretch;
  }}
  .card {{
    background: #ffffff;
    border: 1px solid #cbd5e1;
    border-top: 3.5px solid #0284c7;
    border-radius: 6px;
    padding: 4.5mm 5mm;
    box-shadow: 0 1px 3px rgba(15,23,42,0.06);
  }}
  .card-teal {{ border-top-color: #0f766e; }}
  .card-amber {{ border-top-color: #d97706; }}
  .card-red {{ border-top-color: #dc2626; }}
  .card h3 {{
    font-size: 11.5pt;
    color: #0f172a;
    margin-bottom: 2.5mm;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 1.5mm;
  }}
  .card p, .card li {{
    font-size: 9.4pt;
    line-height: 1.38;
    color: #334155;
  }}
  .card ul {{
    padding-left: 5mm;
  }}
  .card li {{
    margin-bottom: 1.5mm;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 8.8pt;
    background: #ffffff;
  }}
  th, td {{
    border: 1px solid #cbd5e1;
    padding: 2.3mm 3mm;
    text-align: left;
  }}
  th {{
    background: #0f172a;
    color: #ffffff;
    font-weight: 600;
  }}
  tr:nth-child(even) td {{
    background: #f1f5f9;
  }}
  pre {{
    background: #0f172a;
    color: #e2e8f0;
    padding: 3.5mm 4.5mm;
    border-radius: 5px;
    border-left: 4px solid #38bdf8;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 8.1pt;
    line-height: 1.28;
    white-space: pre-wrap;
  }}
  .img-box {{
    display: flex;
    justify-content: center;
    align-items: center;
    background: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 2mm;
    overflow: hidden;
  }}
  .img-box img {{
    max-width: 100%;
    max-height: 105mm;
    object-fit: contain;
  }}
  .kpi-row {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 4mm;
  }}
  .kpi {{
    background: #0f172a;
    color: #ffffff;
    padding: 3.5mm 4mm;
    border-radius: 6px;
    border-left: 4px solid #38bdf8;
    text-align: center;
  }}
  .kpi-val {{
    font-size: 16pt;
    font-weight: 800;
    color: #38bdf8;
  }}
  .kpi-lbl {{
    font-size: 8pt;
    color: #cbd5e1;
    margin-top: 1mm;
  }}
</style>
</head>
<body>

<!-- SLIDE 1: PORTADA -->
<section class="slide slide-cover">
  <div style="border-left: 5px solid #38bdf8; padding-left: 7mm;">
    <p style="font-size: 11pt; letter-spacing: 2px; color: #38bdf8; font-weight: 700; text-transform: uppercase;">
      Universidad de Sevilla · E.T.S. Ingeniería Informática · Dpto. LSI
    </p>
    <p style="font-size: 10.5pt; color: #cbd5e1; margin-top: 2mm;">
      Seguridad en Sistemas Informáticos y en Internet (Curso 2026/2027) — CAI 4
    </p>
    <h1 style="font-size: 25pt; font-weight: 800; line-height: 1.2; margin: 6mm 0 4mm 0; color: #ffffff;">
      AUDITORÍA Y ANÁLISIS EXPERIMENTAL DE GNUPG (OPENPGP) FRENTE A S/MIME (PKCS#7/CMS)
    </h1>
    <p style="font-size: 13pt; color: #bae6fd; font-weight: 500;">
      Criptografía Híbrida, Sobre Digital, Modelos de Confianza (Web of Trust vs. PKI X.509v3),<br>
      Auditoría Red Team (EFAIL, Key Spoofing, Cabeceras) e Integración Antivirus Post-Descifrado (ClamAV)
    </p>
  </div>

  <div style="margin-top: 12mm; display: grid; grid-template-columns: 1.3fr 1fr; gap: 8mm; background: rgba(15,23,42,0.65); padding: 5mm 7mm; border-radius: 8px; border: 1px solid rgba(56,189,248,0.35);">
    <div>
      <p style="font-size: 10pt; color: #38bdf8; font-weight: 700; margin-bottom: 2mm;">SECURITY TEAM 3 (GRUPO 3) — PONENTES</p>
      <p style="font-size: 11pt; color: #ffffff; line-height: 1.5;">
        • <strong>Kleber Leonardo de Carvalho</strong> (Fundamentos, Sobre Digital y Lab 1 OpenPGP)<br>
        • <strong>Paula Benítez</strong> (Jerarquía PKI X.509v3, Lab 2 S/MIME y Revocación CRL)<br>
        • <strong>Luigui Juan Guillermo Ramos</strong> (Auditoría Red Team EFAIL/ClamAV y Benchmarking)
      </p>
    </div>
    <div>
      <p style="font-size: 10pt; color: #38bdf8; font-weight: 700; margin-bottom: 2mm;">METADATOS DE ENTREGA Y EXPOSICIÓN</p>
      <p style="font-size: 10pt; color: #e2e8f0; line-height: 1.55;">
        • <strong>Herramientas:</strong> GnuPG v2.4.9 &amp; OpenSSL CMS v4.1.0<br>
        • <strong>Bloque Teórico:</strong> Tema 2 (Integridad) y Tema 3 (Parte 4)<br>
        • <strong>Entrega / Defensa:</strong> 25/11/2026 · Exposición: 27/11/2026 (10:30h)
      </p>
    </div>
  </div>
</section>

<!-- SLIDE 2: MOTIVACIÓN, PROBLEMA SMTP Y MARCO LEGAL -->
<section class="slide">
  <div class="topbar">
    <div class="topbar-title">1. El Problema de la Inseguridad Nativa en SMTP y el Marco Legal</div>
    <div class="topbar-meta">
      <span class="badge">Ponente: Kleber Leonardo de Carvalho</span>
      <span class="badge-time">Tiempo: 00:00 - 01:15</span>
    </div>
  </div>
  <div class="content">
    <div class="grid-3">
      <div class="card card-red">
        <h3>1. Vulnerabilidad de SMTP (RFC 5321)</h3>
        <ul>
          <li><strong>Tránsito Multi-Salto:</strong> Un correo atraviesa múltiples MTAs/Relays.</li>
          <li><strong>STARTTLS no es E2EE:</strong> Cifra solo el enlace punto a punto; el correo queda <strong>en claro en la memoria y disco</strong> de cada servidor intermedio.</li>
          <li><strong>Riesgos Críticos:</strong> Espionaje pasivo (<em>Sniffing</em>), modificación silenciosa y suplantación (<em>Spoofing</em>).</li>
        </ul>
      </div>
      <div class="card">
        <h3>2. Solución: El Sobre Digital E2EE</h3>
        <ul>
          <li>Proteger el objeto de información <strong>en el origen (MUA emisor)</strong> antes de tocar la red.</li>
          <li>Garantizar las 4 propiedades de SSII:<br>
            1. <strong>Confidencialidad</strong> (Cifrado simétrico)<br>
            2. <strong>Integridad</strong> (Hash SHA-256/512)<br>
            3. <strong>Autenticidad</strong> (Clave pública)<br>
            4. <strong>No Repudio</strong> (Firma digital)</li>
        </ul>
      </div>
      <div class="card card-teal">
        <h3>3. Marco Legal (Tema 3 Parte 4, Pág. 15)</h3>
        <ul>
          <li><strong>Art. 18.3 y 18.4 Constitución Española:</strong> Garantiza el secreto de las comunicaciones y limita el uso informático.</li>
          <li><strong>Art. 197.1 Código Penal:</strong> Prisión de <strong>1 a 4 años</strong> y multa de 12 a 24 meses por interceptar correos electrónicos.</li>
          <li><strong>RGPD (Art. 9 y 32) y ENS Nivel ALTO:</strong> Cifrado obligatorio en datos clínicos.</li>
        </ul>
      </div>
    </div>
    <div class="kpi-row">
      <div class="kpi"><div class="kpi-val">5,356 b/B</div><div class="kpi-lbl">Entropía SMTP Texto Plano (100% Expuesto)</div></div>
      <div class="kpi"><div class="kpi-val">7,770 b/B</div><div class="kpi-lbl">Entropía Sobre Digital OpenPGP (AES-256)</div></div>
      <div class="kpi"><div class="kpi-val">7,948 b/B</div><div class="kpi-lbl">Entropía Sobre Digital S/MIME (CMS DER)</div></div>
      <div class="kpi"><div class="kpi-val">1 a 4 Años</div><div class="kpi-lbl">Pena Prisión Art. 197.1 Código Penal</div></div>
    </div>
  </div>
  <div class="footer">
    <span>CAI 4 — Seguridad en Sistemas Informáticos y en Internet (Universidad de Sevilla)</span>
    <span>Security Team 3 · Diapositiva 2 de 10</span>
  </div>
</section>

<!-- SLIDE 3: ARQUITECTURA DEL SOBRE DIGITAL Y CRIPTOGRAFÍA HÍBRIDA -->
<section class="slide">
  <div class="topbar">
    <div class="topbar-title">2. Arquitectura Criptográfica del Sobre Digital (Criptografía Híbrida)</div>
    <div class="topbar-meta">
      <span class="badge">Ponente: Kleber Leonardo de Carvalho</span>
      <span class="badge-time">Tiempo: 01:15 - 02:30</span>
    </div>
  </div>
  <div class="content">
    <div class="grid-2">
      <div class="card">
        <h3>Tubería del Emisor (Dr. Carlos Mendoza &rarr; Envío)</h3>
        <ul>
          <li><strong>Paso 1 — Firma Digital (No Repudio):</strong> Se calcula <code>SHA-512(M)</code> y se firma con <code>K_priv</code> del emisor (EdDSA Ed25519 o RSA-3072).</li>
          <li><strong>Paso 2 — Compresión Pre-Cifrado (OpenPGP):</strong> Se comprime <code>ZLIB(M || Firma)</code>. <em>(Tema 3 P.4 pág. 6: fortalece el cifrado eliminando redundancia estadística antes de aplicar AES)</em>.</li>
          <li><strong>Paso 3 — Clave de Sesión Efímera:</strong> CSPRNG genera una clave simétrica <code>K_sim</code> de 256 bits de un solo uso (AES-256 reemplaza al histórico IDEA de 128 bits de PGP 1991).</li>
          <li><strong>Paso 4 — Envoltura Asimétrica:</strong> <code>K_sim</code> se cifra con la clave pública del receptor (<code>Cv25519</code> en paquete <code>PKESK</code> o <code>RSA</code> en <code>KeyTransRecipientInfo</code>).</li>
        </ul>
      </div>
      <div class="card card-teal">
        <h3>Tubería de la Receptora (Dra. Elena Vázquez &rarr; Recepción)</h3>
        <ul>
          <li><strong>Paso 1 — Desencapsulado Asimétrico:</strong> Con su clave privada <code>K_priv</code>, descifra el paquete de cabecera y recupera la clave efímera <code>K_sim</code>.</li>
          <li><strong>Paso 2 — Descifrado Simétrico y Verificación MDC:</strong> Descifra el payload con AES-256 y valida el paquete <strong>MDC (Tag 19 SHA-1 / AEAD)</strong> contra manipulaciones activas.</li>
          <li><strong>Paso 3 — Descompresión:</strong> Infla el paquete ZLIB y separa el mensaje original <code>M</code> de la firma digital.</li>
          <li><strong>Paso 4 — Validación de Confianza:</strong> Verifica la firma del emisor contra su anillo <strong>Web of Trust</strong> (OpenPGP) o contra la <strong>Root CA X.509v3 + CRL</strong> (S/MIME).</li>
        </ul>
      </div>
    </div>
    <pre>Fórmula del Sobre Digital:  E = &lt; Enc_{{K_sim}}( Compress_{{ZLIB}}( M || Sign_{{K_priv,A}}(H(M)) ) ) ,  Enc_{{K_pub,B}}(K_sim) &gt;</pre>
  </div>
  <div class="footer">
    <span>CAI 4 — Seguridad en Sistemas Informáticos y en Internet (Universidad de Sevilla)</span>
    <span>Security Team 3 · Diapositiva 3 de 10</span>
  </div>
</section>

<!-- SLIDE 4: LABORATORIO 1 - OPENPGP / GNUPG Y DISECCIÓN RFC 4880 -->
<section class="slide">
  <div class="topbar">
    <div class="topbar-title">3. Laboratorio 1: GnuPG v2.4.9 (OpenPGP), Web of Trust y Paquetes RFC 4880</div>
    <div class="topbar-meta">
      <span class="badge">Ponente: Kleber Leonardo de Carvalho</span>
      <span class="badge-time">Tiempo: 02:30 - 04:00</span>
    </div>
  </div>
  <div class="content">
    <div class="grid-2">
      <div class="card">
        <h3>Resultados Reales del Lab 1 (<code>01_openpgp_gnupg_lab.py</code>)</h3>
        <ul>
          <li><strong>ECC vs RSA (Tema 3 Parte 2):</strong> Generación de par <code>Ed25519 + Cv25519</code> en <strong>42,83 ms</strong> frente a <strong>214,58 ms</strong> en <code>RSA-3072</code> (<strong>5,01x más rápido</strong>).</li>
          <li><strong>Web of Trust Verificada:</strong> Firma cruzada de claves (<code>gpg --quick-sign-key</code>) elevando la validez del UID de Carlos en el anillo de Elena a <code>[ full ]</code>.</li>
          <li><strong>Revocación de Emergencia:</strong> Activación e importación del certificado <code>carlos_revocation_cert.asc</code> transicionando el estado de la clave a <code>pub:r:</code> (revocada).</li>
        </ul>
        <pre>$ gpg --list-sigs 17163393CD19842EC1DF121DA814F04A062897B3
pub   ed25519 2026-11-20 [SC] [expires: 2027-11-20]
uid           [  full  ] Dr. Carlos Mendoza &lt;cmendoza@hospital-us.es&gt;
sig 3        A814F04A062897B3 2026-11-20  [self-signature]
sig          2969DBA2D3F9C957 2026-11-20  Dra. Elena Vazquez</pre>
      </div>
      <div class="card card-teal">
        <h3>Anatomía de los 6 Paquetes RFC 4880 (<code>--list-packets -vv</code>)</h3>
        <table>
          <thead>
            <tr><th>Offset</th><th>Tag RFC 4880</th><th>Función Criptográfica Real</th></tr>
          </thead>
          <tbody>
            <tr><td><code>off=0</code></td><td><strong>Tag 1 (PKESK)</strong></td><td>Clave sesión AES-256 envuelta con ECDH <code>Cv25519</code> (<code>8C31DDEDE8274B11</code>).</td></tr>
            <tr><td><code>off=96</code></td><td><strong>Tag 18 (SEIPD)</strong></td><td>Cuerpo cifrado <code>AES256.CFB</code> con protección de integridad <code>mdc_method=2</code>.</td></tr>
            <tr><td><code>off=117</code></td><td><strong>Tag 8 (Compressed)</strong></td><td>Compresión previa <code>algo=2 (ZLIB)</code>.</td></tr>
            <tr><td><code>off=119</code></td><td><strong>Tag 4 (OnePassSig)</strong></td><td>Cabecera de firma en 1 pasada (<code>SHA-512 + EdDSA</code>).</td></tr>
            <tr><td><code>off=134</code></td><td><strong>Tag 11 (Literal)</strong></td><td>Datos clínicos en claro (<code>784 bytes</code>).</td></tr>
            <tr><td><code>off=958</code></td><td><strong>Tag 2 (Sig) + Tag 19</strong></td><td>Firma Ed25519 (<code>117 B</code>) + Hash <code>MDC</code> de 20 B.</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
  <div class="footer">
    <span>CAI 4 — Seguridad en Sistemas Informáticos y en Internet (Universidad de Sevilla)</span>
    <span>Security Team 3 · Diapositiva 4 de 10</span>
  </div>
</section>

<!-- SLIDE 5: LABORATORIO 2 - S/MIME, PKI X.509v3 Y REVOCACIÓN CRL -->
<section class="slide">
  <div class="topbar">
    <div class="topbar-title">4. Laboratorio 2: S/MIME Corporativo (PKCS#7/CMS), PKI X.509v3 y Revocación CRL</div>
    <div class="topbar-meta">
      <span class="badge">Ponente: Paula Benítez</span>
      <span class="badge-time">Tiempo: 04:00 - 05:30</span>
    </div>
  </div>
  <div class="content">
    <div class="grid-2">
      <div class="card">
        <h3>Jerarquía PKI Hospitalaria y Patrón Sign-then-Encrypt</h3>
        <ul>
          <li><strong>Root CA Corporativa:</strong> <code>CN=Hospital US Corporate Root CA</code> (RSA-3072, X.509v3 con <code>keyCertSign, cRLSign</code>).</li>
          <li><strong>Certificados de Usuario S/MIME:</strong> Extensión crítica <code>extendedKeyUsage = emailProtection</code> y <code>nonRepudiation</code>.</li>
          <li><strong>1º Firma CMS:</strong> <code>openssl cms -sign -md sha256</code> genera bloque MIME <code>multipart/signed</code> (<code>3.909 bytes</code>).</li>
          <li><strong>2º Sobre Digital CMS:</strong> <code>openssl cms -encrypt -AES-256-CBC</code> encapsula el correo firmado en <code>pkcs7-envelopedData</code> (<code>6.386 bytes</code>).</li>
        </ul>
      </div>
      <div class="card card-amber">
        <h3>Revocación Inmediata mediante Lista CRL (<code>-crl_check</code>)</h3>
        <ul>
          <li>En una organización con miles de empleados, S/MIME permite revocar centralizadamente una credencial comprometida en la CA.</li>
          <li>Al revocar el certificado de Carlos (Serial <code>0x1000</code>) y publicar <code>hospital_root.crl</code>, OpenSSL bloquea la verificación en toda la red:</li>
        </ul>
        <pre>$ openssl ca -config openssl_smime.cnf -revoke carlos.crt
$ openssl ca -config openssl_smime.cnf -gencrl -out hospital_root.crl
$ openssl cms -verify -crl_check -in mensaje_descifrado_firmado.eml \
              -CAfile ca_with_crl.pem
CMS Verification failure
error:17000064:CMS routines:cms_signerinfo_verify_cert:
certificate verify error: Verify error: certificate revoked</pre>
      </div>
    </div>
  </div>
  <div class="footer">
    <span>CAI 4 — Seguridad en Sistemas Informáticos y en Internet (Universidad de Sevilla)</span>
    <span>Security Team 3 · Diapositiva 5 de 10</span>
  </div>
</section>

<!-- SLIDE 6: EVIDENCIA COMPARATIVA DE PAQUETES RFC 4880 vs ASN.1 CMS -->
<section class="slide">
  <div class="topbar">
    <div class="topbar-title">5. Evidencia Experimental: Estructura de Paquetes RFC 4880 vs. ASN.1 CMS</div>
    <div class="topbar-meta">
      <span class="badge">Ponente: Paula Benítez</span>
      <span class="badge-time">Tiempo: 05:30 - 06:45</span>
    </div>
  </div>
  <div class="content">
    <div class="img-box">
      <img src="{evid_dir}/evidencia_2_diseccion_paquetes_rfc4880_cms.png" alt="Disección de Paquetes RFC 4880 vs ASN.1 CMS">
    </div>
    <div class="grid-2" style="flex: 0;">
      <div class="card" style="padding: 2.5mm 4mm;">
        <p><strong>Contraste Clave 1 (Identificación de Clave):</strong> OpenPGP referencia la subclave receptora por su <strong>KeyID de 64 bits</strong> (<code>8C31DDEDE8274B11</code>), mientras que S/MIME incluye el <strong>DN completo de la CA Emisora + Número de Serie X.509</strong> (<code>serialNumber: 4097</code>).</p>
      </div>
      <div class="card card-teal" style="padding: 2.5mm 4mm;">
        <p><strong>Contraste Clave 2 (Eficiencia de Flujo):</strong> OpenPGP procesa compresión, firma y cifrado en <strong>una sola tubería binaria streaming</strong> (<code>One-Pass-Sig</code>), mientras que S/MIME anida dos estructuras MIME separadas.</p>
      </div>
    </div>
  </div>
  <div class="footer">
    <span>CAI 4 — Seguridad en Sistemas Informáticos y en Internet (Universidad de Sevilla)</span>
    <span>Security Team 3 · Diapositiva 6 de 10</span>
  </div>
</section>

<!-- SLIDE 7: LABORATORIO 3 - AUDITORÍA RED TEAM Y DEFENSAS BLUE TEAM -->
<section class="slide">
  <div class="topbar">
    <div class="topbar-title">6. Laboratorio 3: Auditoría Red Team (Sniffing, Spoofing, EFAIL y Malware ClamAV)</div>
    <div class="topbar-meta">
      <span class="badge">Ponente: Luigui Juan Guillermo Ramos</span>
      <span class="badge-time">Tiempo: 06:45 - 08:15</span>
    </div>
  </div>
  <div class="content">
    <div class="img-box" style="max-height: 76mm;">
      <img src="{evid_dir}/evidencia_3_auditoria_redteam_efail_clamav.png" alt="Auditoría Red Team y Controles Blue Team" style="max-height: 72mm;">
    </div>
    <div class="grid-2">
      <div class="card card-red" style="padding: 3mm 4mm;">
        <h3>Vectores Atacados (Red Team)</h3>
        <ul>
          <li><strong>3.1 Fuga de Cabeceras en Wireshark:</strong> El cuerpo está cifrado (entropía &gt;7,77 b/B), pero <code>Subject:</code>, <code>From:</code> y <code>To:</code> viajan en claro si no se protegen.</li>
          <li><strong>3.2 Key Spoofing &amp; 3.3 EFAIL (CVE-2017-17688):</strong> Mallory inyecta una clave con el UID del Dr. Carlos y manipula 1 byte del paquete <code>SEIPD</code>.</li>
        </ul>
      </div>
      <div class="card card-teal" style="padding: 3mm 4mm;">
        <h3>Controles Verificados (Blue Team — Tema 3 P.4 Pág. 17)</h3>
        <ul>
          <li><strong>Bloqueo WoT y MDC Tag 19:</strong> GnuPG rechaza la clave falsa (<code>Unusable public key</code>) y aborta el criptograma manipulado.</li>
          <li><strong>3.4 Malware Cifrado + Hook ClamAV:</strong> El adjunto EICAR cifrado evade al 100% el Gateway SMTP, pero es <strong>interceptado y puesto en cuarentena por el Hook ClamAV tras el descifrado</strong>.</li>
        </ul>
      </div>
    </div>
  </div>
  <div class="footer">
    <span>CAI 4 — Seguridad en Sistemas Informáticos y en Internet (Universidad de Sevilla)</span>
    <span>Security Team 3 · Diapositiva 7 de 10</span>
  </div>
</section>

<!-- SLIDE 8: LABORATORIO 4 - BENCHMARKING CUANTITATIVO -->
<section class="slide">
  <div class="topbar">
    <div class="topbar-title">7. Laboratorio 4: Benchmarking Empírico de Latencia y Overhead (10 KB a 5 MB)</div>
    <div class="topbar-meta">
      <span class="badge">Ponente: Luigui Juan Guillermo Ramos</span>
      <span class="badge-time">Tiempo: 08:15 - 09:15</span>
    </div>
  </div>
  <div class="content">
    <div class="img-box" style="max-height: 76mm;">
      <img src="{evid_dir}/evidencia_1_benchmark_openpgp_vs_smime.png" alt="Benchmark OpenPGP vs S/MIME" style="max-height: 72mm;">
    </div>
    <table>
      <thead>
        <tr>
          <th>Payload Original</th>
          <th>OpenPGP (ECC+AES256+ZLIB) Firma+Cifr.</th>
          <th>OpenPGP Desc.+Verif.</th>
          <th>S/MIME (RSA3072+AES256) Firma+Cifr.</th>
          <th>S/MIME Desc.+Verif.</th>
          <th>Tamaño OpenPGP (ZLIB)</th>
          <th>Tamaño OpenPGP (Sin Compr.)</th>
          <th>Tamaño S/MIME (Sign+Encrypt)</th>
        </tr>
      </thead>
      <tbody>
        <tr><td><strong>10 KB</strong></td><td><strong>5,67 ms</strong></td><td><strong>6,75 ms</strong></td><td>12,97 ms</td><td>10,43 ms</td><td>691 B (6,7%)</td><td>14.337 B (140,0%)</td><td>23.781 B (232,2%)</td></tr>
        <tr><td><strong>100 KB</strong></td><td><strong>7,17 ms</strong></td><td><strong>12,27 ms</strong></td><td>18,77 ms</td><td>19,23 ms</td><td>1.244 B (1,2%)</td><td>139.153 B (135,9%)</td><td>192.810 B (188,3%)</td></tr>
        <tr><td><strong>1.000 KB (1 MB)</strong></td><td><strong>17,90 ms</strong></td><td><strong>10,69 ms</strong></td><td>19,26 ms</td><td>22,57 ms</td><td>6.330 B (0,6%)</td><td>1.387.287 B (135,5%)</td><td>1.882.810 B (183,9%)</td></tr>
        <tr><td><strong>5.000 KB (5 MB)</strong></td><td><strong>25,46 ms</strong></td><td><strong>15,99 ms</strong></td><td>47,63 ms</td><td>58,58 ms</td><td>28.800 B (0,6%)</td><td>6.934.550 B (135,4%)</td><td>9.393.909 B (183,5%)</td></tr>
      </tbody>
    </table>
  </div>
  <div class="footer">
    <span>CAI 4 — Seguridad en Sistemas Informáticos y en Internet (Universidad de Sevilla)</span>
    <span>Security Team 3 · Diapositiva 8 de 10</span>
  </div>
</section>

<!-- SLIDE 9: MATRIZ DE DECISIÓN PARA EL CISO Y BUENAS PRÁCTICAS -->
<section class="slide">
  <div class="topbar">
    <div class="topbar-title">8. Matriz de Decisión Estratégica para el CISO y Decálogo de Hardening</div>
    <div class="topbar-meta">
      <span class="badge">Ponente: Paula Benítez &amp; Luigui Ramos</span>
      <span class="badge-time">Tiempo: 09:15 - 09:45</span>
    </div>
  </div>
  <div class="content">
    <div class="grid-2">
      <div class="card">
        <h3>¿Cuándo elegir OpenPGP (GnuPG) vs. S/MIME?</h3>
        <ul>
          <li><strong>Elegir S/MIME (PKI X.509v3):</strong> En entornos corporativos, hospitalarios o gubernamentales con directorio centralizado (Active Directory / MDM), donde el CISO necesita aprovisionar certificados automáticamente y revocar empleados dados de baja en segundos vía <strong>CRL / OCSP</strong>.</li>
          <li><strong>Elegir OpenPGP (GnuPG):</strong> En comunicaciones inter-organizativas, equipos de respuesta a incidentes (<strong>CERT / CSIRT</strong>), desarrollo de software libre (firmado de commits Git y paquetes) y pipelines automatizados de transferencia de datos donde la compresión previa y curvas <code>Ed25519/Cv25519</code> reducen latencia y ancho de banda.</li>
        </ul>
      </div>
      <div class="card card-teal">
        <h3>Decálogo de Hardening Verificado en el Laboratorio</h3>
        <ul>
          <li><strong>1. Algoritmos Modernos:</strong> Usar <code>Ed25519/Cv25519</code> o <code>RSA &ge; 3072 bits</code> con <code>SHA-256/512</code> y <code>AES-256</code>.</li>
          <li><strong>2. Anti-EFAIL Obligatorio:</strong> Exigir paquetes <code>SEIPD + MDC Tag 19</code> o <code>AEAD OCB</code> y deshabilitar carga de recursos externos en clientes de correo.</li>
          <li><strong>3. Protección de Metadatos:</strong> Habilitar <em>Memory Hole / Protected Headers</em> para cifrar la cabecera <code>Subject:</code>.</li>
          <li><strong>4. Prohibir <code>--trust-model always</code>:</strong> Forzar validación estricta de firmas en el anillo o cadena CA.</li>
          <li><strong>5. Antimalware en Endpoint:</strong> Integrar un hook <strong>ClamAV post-descifrado</strong> para inspeccionar adjuntos antes de su apertura.</li>
        </ul>
      </div>
    </div>
  </div>
  <div class="footer">
    <span>CAI 4 — Seguridad en Sistemas Informáticos y en Internet (Universidad de Sevilla)</span>
    <span>Security Team 3 · Diapositiva 9 de 10</span>
  </div>
</section>

<!-- SLIDE 10: DEMOSTRACIÓN REPRODUCIBLE Y CIERRE -->
<section class="slide">
  <div class="topbar">
    <div class="topbar-title">9. Reproducibilidad para el Cluster y Conclusiones Finales</div>
    <div class="topbar-meta">
      <span class="badge">Security Team 3 (Kleber · Paula · Luigui)</span>
      <span class="badge-time">Tiempo: 09:45 - 10:00</span>
    </div>
  </div>
  <div class="content">
    <div class="grid-2">
      <div class="card">
        <h3>Verificación Instantánea por los Equipos del Cluster</h3>
        <p style="margin-bottom: 2mm;">Todo el laboratorio práctico entregado es 100% autónomo y se ejecuta en menos de 10 segundos:</p>
        <pre>$ python3 laboratorio/run_all_tests.py
[LAB 1] OpenPGP / GnuPG (Ed25519/Cv25519, WoT, RFC 4880, Revocación) -> OK
[LAB 2] S/MIME & PKI X.509v3 (Root CA, CMS EnvelopedData, CRL Check) -> OK
[LAB 3] Auditoría Red Team (Sniffing, Spoofing, EFAIL MDC, ClamAV)   -> OK
[LAB 4] Benchmarking (10 KB - 5 MB) y Evidencias Visuales PNG        -> OK
[ÉXITO TOTAL] SUITE COMPLETA CAI-4 EJECUTADA Y VERIFICADA.</pre>
      </div>
      <div class="card card-teal">
        <h3>Conclusiones Principales del Trabajo</h3>
        <ul>
          <li>El <strong>Sobre Digital</strong> resuelve eficazmente la falta de seguridad de SMTP combinando velocidad simétrica (<code>AES-256</code>) y gestión asimétrica (<code>ECC / RSA</code>).</li>
          <li><strong>OpenPGP</strong> destaca en rendimiento y ahorro de tamaño gracias a su compresión <code>ZLIB</code> pre-cifrado y curvas <code>Ed25519/Cv25519</code>.</li>
          <li><strong>S/MIME</strong> destaca en gobernanza corporativa y revocación centralizada inmediata mediante jerarquías <strong>PKI X.509v3 y CRL</strong>.</li>
          <li>La criptografía debe complementarse con <strong>controles de implementación</strong>: verificación MDC anti-EFAIL, protección de cabeceras y escaneo <strong>ClamAV post-descifrado</strong>.</li>
        </ul>
      </div>
    </div>
  </div>
  <div class="footer">
    <span>¡Muchas gracias por su atención! — Quedamos a disposición del Profesor y del Cluster para preguntas y deliberación</span>
    <span>Security Team 3 · Diapositiva 10 de 10</span>
  </div>
</section>

</body>
</html>
"""
    with open(HTML_OUT, "w", encoding="utf-8") as f:
        f.write(html)

    cmd = [
        "brave",
        "--headless",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        f"--print-to-pdf={PDF_OUT}",
        HTML_OUT,
    ]
    subprocess.run(cmd, check=True)
    pdfinfo = subprocess.check_output(["pdfinfo", PDF_OUT], text=True)
    pages_m = re.search(r"Pages:\s+(\d+)", pdfinfo)
    pages = int(pages_m.group(1)) if pages_m else -1
    print(f"[OK] Presentación generada: {PDF_OUT} ({pages} diapositivas 16:9)")


if __name__ == "__main__":
    build_presentation()
