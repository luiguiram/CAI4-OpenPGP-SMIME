#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
========================================================================================
GENERADOR DE INFORMES PDF OFICIALES - CAI 4 (GNUPG / OPENPGP vs S/MIME)
Módulo: generate_pdf.py
Equipo: Security Team 3 (Grupo 3) - Kleber Leonardo de Carvalho, Paula Benítez, Luigui Juan Guillermo Ramos
Asignatura: Seguridad en Sistemas Informáticos y en Internet - CAI 4
Universidad de Sevilla - E.T.S. Ingeniería Informática
========================================================================================
"""

import os
import re
import subprocess
import markdown

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DIAGRAM_SOBRE_DIGITAL_HTML = """
<div class="arch-diagram">
  <div class="arch-title">ARQUITECTURA CRIPTOGRÁFICA DEL SOBRE DIGITAL HÍBRIDO (OPENPGP RFC 4880 vs. S/MIME PKCS#7/CMS)</div>
  <div class="arch-grid">
    <div class="arch-box arch-emisor">
      <div class="arch-box-hdr">1. EMISOR (Dr. Carlos Mendoza) — Construcción</div>
      <ul>
        <li><strong>1.1 Resumen Hash:</strong> <code>H(M)</code> con SHA-512 / SHA-256</li>
        <li><strong>1.2 Firma Digital:</strong> <code>Sign(K_priv_A, H(M))</code> (Ed25519 / RSA-3072) &rarr; <em>Integridad, Autenticidad y No Repudio</em></li>
        <li><strong>1.3 Compresión Previa:</strong> <code>ZLIB(M || Firma)</code> (OpenPGP Tag 8) &rarr; <em>Elimina redundancia estadística</em></li>
        <li><strong>1.4 Cifrado Simétrico:</strong> <code>AES-256(K_sim_efimera)</code> + <code>MDC Tag 19</code></li>
        <li><strong>1.5 Sobre Asimétrico:</strong> <code>Enc(K_pub_B, K_sim_efimera)</code> (Cv25519 / RSA)</li>
      </ul>
    </div>
    <div class="arch-arrow">&Longrightarrow;<br><span>Canal SMTP<br>ASCII Armor<br>o Base64 MIME</span><br>&Longrightarrow;</div>
    <div class="arch-box arch-receptor">
      <div class="arch-box-hdr">2. RECEPTORA (Dra. Elena Vázquez) — Apertura</div>
      <ul>
        <li><strong>2.1 Desencapsulado Asimétrico:</strong> <code>Dec(K_priv_B, PKESK)</code> &rarr; Recupera <code>K_sim_efimera</code></li>
        <li><strong>2.2 Descifrado Simétrico y MDC:</strong> <code>AES-256-Dec</code> + Verificación de integridad del criptograma (Anti-EFAIL)</li>
        <li><strong>2.3 Descompresión:</strong> <code>ZLIB-Inflate</code> &rarr; Extrae <code>M</code> y <code>Firma</code></li>
        <li><strong>2.4 Validación de Identidad:</strong> Verifica firma con <code>K_pub_A</code> contra <em>Web of Trust</em> o <em>Root CA X.509 + CRL</em></li>
        <li><strong>2.5 Hook Endpoint Antivirus:</strong> Escaneo post-descifrado <strong>ClamAV</strong></li>
      </ul>
    </div>
  </div>
</div>
"""

DIAGRAM_LAB_SUITE_HTML = """
<div class="arch-diagram">
  <div class="arch-title">ARQUITECTURA DEL LABORATORIO EXPERIMENTAL AUTOMATIZADO (laboratorio/run_all_tests.py)</div>
  <div class="lab-grid">
    <div class="lab-card">
      <div class="lab-hdr">Lab 1: 01_openpgp_gnupg_lab.py</div>
      <p>Keyrings aislados (Ed25519/Cv25519 vs RSA-3072), firma cruzada <em>Web of Trust</em>, Sobre Digital AES-256+SHA-512+ZLIB, disección RFC 4880 (<code>--list-packets -vv</code>) y revocación (<code>.rev</code>).</p>
    </div>
    <div class="lab-card">
      <div class="lab-hdr">Lab 2: 02_smime_pki_lab.py</div>
      <p>Despliegue Root CA Hospitalaria X.509v3, certificados <code>emailProtection</code>, firma CMS <code>multipart/signed</code>, sobre <code>EnvelopedData</code>, inspección ASN.1 y bloqueo por <code>CRL</code>.</p>
    </div>
    <div class="lab-card">
      <div class="lab-hdr">Lab 3: 03_redteam_auditoria_ataques.py</div>
      <p>3.1 Sniffing SMTP, Entropía Shannon y Cabeceras · 3.2 Key Spoofing contra WoT · 3.3 Maleabilidad EFAIL vs MDC Tag 19 · 3.4 Malware Cifrado (EICAR) + Hook ClamAV.</p>
    </div>
    <div class="lab-card">
      <div class="lab-hdr">Lab 4: 04_benchmark_y_evidencias.py</div>
      <p>Benchmarking empírico (10 KB, 100 KB, 1 MB y 5 MB): latencia de Firma+Cifrado y Descifrado+Verificación, impacto de compresión ZLIB vs Doble Base64 y generación PNG.</p>
    </div>
  </div>
</div>
"""


def render_md_to_pdf(md_filename, pdf_filename, title):
    md_path = os.path.join(BASE_DIR, md_filename)
    pdf_path = os.path.join(BASE_DIR, pdf_filename)
    html_temp = os.path.join(BASE_DIR, f"_temp_{md_filename}.html")

    with open(md_path, "r", encoding="utf-8") as f:
        text = f.read()

    # Reemplazar bloques mermaid por diagramas vectoriales HTML/CSS de alta precisión
    mermaid_blocks = list(re.finditer(r"```mermaid\n(.*?)```", text, flags=re.DOTALL))
    if len(mermaid_blocks) >= 1:
        text = text.replace(mermaid_blocks[0].group(0), DIAGRAM_SOBRE_DIGITAL_HTML, 1)
    if len(mermaid_blocks) >= 2:
        text = text.replace(mermaid_blocks[1].group(0), DIAGRAM_LAB_SUITE_HTML, 1)

    def render_callout(css_class, label, raw_md):
        clean_lines = [re.sub(r"^>\s?", "", line) for line in raw_md.strip().splitlines()]
        inner = markdown.markdown("\n".join(clean_lines), extensions=["extra"])
        return f'<div class="callout {css_class}"><strong>{label}</strong>{inner}</div>\n'

    text = re.sub(
        r"> \[!IMPORTANT\]\n((?:> .*\n?)+)",
        lambda m: render_callout("callout-important", "APORTACIÓN CLAVE DEL SECURITY TEAM 3:", m.group(1)),
        text,
    )
    text = re.sub(
        r"> \[!NOTE\]\n((?:> .*\n?)+)",
        lambda m: render_callout("callout-note", "NOTA NORMATIVA:", m.group(1)),
        text,
    )
    text = re.sub(
        r"> \[!WARNING\]\n((?:> .*\n?)+)",
        lambda m: render_callout("callout-warning", "HALLAZGO DE AUDITORÍA RED TEAM / BLUE TEAM:", m.group(1)),
        text,
    )

    body_html = markdown.markdown(text, extensions=["tables", "fenced_code", "extra", "sane_lists"])
    body_html = body_html.replace('src="evidencias/', f'src="file://{BASE_DIR}/evidencias/')

    html_content = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>{title}</title>
<style>
  @page {{
    size: A4;
    margin: 12mm 13mm 12mm 13mm;
  }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
    color: #1e293b;
    line-height: 1.38;
    font-size: 8.6pt;
  }}
  h1 {{
    font-size: 14.2pt;
    color: #0f172a;
    border-bottom: 2px solid #0284c7;
    padding-bottom: 3px;
    margin-top: 10px;
    margin-bottom: 5px;
    page-break-after: avoid;
  }}
  h2 {{
    font-size: 11.2pt;
    color: #0369a1;
    border-bottom: 1px solid #cbd5e1;
    padding-bottom: 2px;
    margin-top: 10px;
    margin-bottom: 4px;
    page-break-after: avoid;
  }}
  h3 {{
    font-size: 9.6pt;
    color: #0284c7;
    margin-top: 7px;
    margin-bottom: 3px;
    page-break-after: avoid;
  }}
  p, ul, ol {{
    margin-top: 2.5px;
    margin-bottom: 3.5px;
  }}
  li {{
    margin-bottom: 1.8px;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 5px 0;
    font-size: 7.7pt;
    page-break-inside: avoid;
  }}
  th, td {{
    border: 1px solid #cbd5e1;
    padding: 3px 5px;
    text-align: left;
    vertical-align: top;
  }}
  th {{
    background-color: #f1f5f9;
    color: #0f172a;
    font-weight: 600;
  }}
  tr:nth-child(even) td {{
    background-color: #f8fafc;
  }}
  code {{
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', 'Courier New', monospace;
    font-size: 7.6pt;
    background-color: #f1f5f9;
    padding: 0.5px 3px;
    border-radius: 3px;
    color: #0369a1;
  }}
  pre {{
    background-color: #0f172a;
    color: #f8fafc;
    border: 1px solid #1e293b;
    border-left: 3.5px solid #0284c7;
    padding: 5px 7px;
    border-radius: 4px;
    font-size: 7.2pt;
    line-height: 1.24;
    margin: 4px 0;
    page-break-inside: avoid;
    white-space: pre-wrap;
    word-break: break-all;
  }}
  pre code {{
    background: none;
    padding: 0;
    color: #e2e8f0;
    font-size: 7.2pt;
  }}
  img {{
    display: block;
    max-width: 96%;
    height: auto;
    margin: 5px auto;
    border: 1px solid #cbd5e1;
    border-radius: 4px;
    page-break-inside: avoid;
  }}
  .callout {{
    padding: 5px 9px;
    margin: 5px 0;
    border-radius: 4px;
    font-size: 8.1pt;
    page-break-inside: avoid;
  }}
  .callout-important {{
    background-color: #eff6ff;
    border-left: 4px solid #0284c7;
    color: #1e3a8a;
  }}
  .callout-note {{
    background-color: #f0fdf4;
    border-left: 4px solid #16a34a;
    color: #14532d;
  }}
  .callout-warning {{
    background-color: #fffbeb;
    border-left: 4px solid #d97706;
    color: #78350f;
  }}
  .arch-diagram {{
    border: 1px solid #94a3b8;
    background-color: #f8fafc;
    border-radius: 5px;
    padding: 6px 8px;
    margin: 6px 0;
    page-break-inside: avoid;
  }}
  .arch-title {{
    font-size: 8.1pt;
    font-weight: 700;
    color: #0f172a;
    text-align: center;
    background-color: #e2e8f0;
    padding: 3px;
    border-radius: 3px;
    margin-bottom: 6px;
  }}
  .arch-grid {{
    display: flex;
    align-items: stretch;
    justify-content: space-between;
    gap: 6px;
  }}
  .arch-box {{
    flex: 1;
    background: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 4px;
    padding: 5px 7px;
    font-size: 7.6pt;
  }}
  .arch-emisor {{ border-top: 3px solid #0284c7; }}
  .arch-receptor {{ border-top: 3px solid #0f766e; }}
  .arch-box-hdr {{
    font-weight: 700;
    color: #0f172a;
    margin-bottom: 3px;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 2px;
  }}
  .arch-arrow {{
    display: flex;
    flex-direction: column;
    justify-content: center;
    align-items: center;
    font-weight: 700;
    color: #0369a1;
    font-size: 8pt;
    padding: 0 4px;
    text-align: center;
  }}
  .arch-arrow span {{
    font-size: 6.8pt;
    color: #475569;
    font-weight: 600;
  }}
  .lab-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 5px;
  }}
  .lab-card {{
    background: #ffffff;
    border: 1px solid #cbd5e1;
    border-left: 3px solid #0284c7;
    border-radius: 4px;
    padding: 4px 6px;
    font-size: 7.5pt;
  }}
  .lab-hdr {{
    font-weight: 700;
    color: #0369a1;
    margin-bottom: 2px;
  }}
  hr {{
    border: 0;
    border-top: 1px solid #cbd5e1;
    margin: 6px 0;
  }}
</style>
</head>
<body>
{body_html}
</body>
</html>"""

    with open(html_temp, "w", encoding="utf-8") as f:
        f.write(html_content)

    cmd = [
        "brave",
        "--headless",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_path}",
        html_temp,
    ]
    subprocess.run(cmd, check=True)
    if os.path.exists(html_temp):
        os.remove(html_temp)

    pdfinfo = subprocess.check_output(["pdfinfo", pdf_path], text=True)
    pages_m = re.search(r"Pages:\s+(\d+)", pdfinfo)
    pages = int(pages_m.group(1)) if pages_m else -1
    size_kb = os.path.getsize(pdf_path) / 1024.0
    print(f"[OK] Generado: {pdf_filename} | Páginas: {pages} | Tamaño: {size_kb:.1f} KB")
    return pages


if __name__ == "__main__":
    p_main = render_md_to_pdf("ST-3-CAI4-Informe.md", "ST-3-CAI4-Informe.pdf", "ST-3-CAI4 - Informe Técnico Principal")
    if p_main > 15:
        raise RuntimeError(f"¡Alerta! El informe principal tiene {p_main} páginas y supera el límite de 15 páginas.")
    render_md_to_pdf("ST-3-CAI4-Anexos.md", "ST-3-CAI4-Anexos.pdf", "ST-3-CAI4 - Anexos de Referencia Técnica")
