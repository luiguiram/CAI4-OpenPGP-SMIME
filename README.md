# CAI 4 — Auditoría y Laboratorio Práctico: GnuPG (OpenPGP) frente a S/MIME (PKCS#7/CMS)

**Universidad de Sevilla — E.T.S. Ingeniería Informática (Dpto. de Lenguajes y Sistemas Informáticos)**  
**Asignatura:** Seguridad en Sistemas Informáticos y en Internet (Curso Académico 2026 / 2027)  
**Equipo:** **Security Team 3 (ST-3 / Grupo 3)** — Kleber Leonardo de Carvalho · Paula Benítez · Luigui Juan Guillermo Ramos  

---

## Descripción General del Proyecto

Este repositorio contiene el trabajo práctico, la auditoría de seguridad Red Team / Blue Team, el *benchmarking* empírico y toda la documentación técnica de la actividad **CAI-4**, centrada en la comparación experimental entre los dos estándares principales de correo electrónico seguro mediante **Sobre Digital (*Digital Envelope*)**:

1. **GnuPG / OpenPGP (RFC 4880 / RFC 9580):** Modelo descentralizado basado en **Red de Confianza (*Web of Trust*)**, compresión previa `ZLIB`, curvas elípticas (`Ed25519` + `Cv25519`) y cifrado simétrico `AES-256` protegido con `MDC` (Tag 19).
2. **S/MIME v4.0 (RFC 8551 / PKCS#7 / CMS RFC 5652):** Modelo jerárquico corporativo basado en **PKI X.509v3** (Autoridad de Certificación Raíz propia), patrón `Sign-then-Encrypt` (`multipart/signed` + `pkcs7-envelopedData`) y revocación centralizada mediante listas **CRL**.

---

## Estructura del Repositorio y Descripción de Cada Componente

```text
ST-3-CAI4/
├── .gitignore
├── README.md
├── ST-3-CAI4-Anexos.md
├── ST-3-CAI4-Anexos.pdf
├── ST-3-CAI4-Informe.md
├── ST-3-CAI4-Informe.pdf
├── ST-3-CAI4-Presentacion.html
├── ST-3-CAI4-Presentacion.pdf
├── ST-3-CAI4.zip
├── generate_pdf.py
├── generate_presentation.py
├── artefactos/
│   ├── auditoria_completa_cai4.log
│   ├── resultados_laboratorio_cai4.json
│   ├── lab1_openpgp/
│   │   ├── carlos_pubkey.asc
│   │   ├── carlos_revocation_cert.asc
│   │   ├── correo_clinico_confidencial.txt
│   │   ├── correo_clinico_confidencial.txt.asc
│   │   ├── correo_descifrado_elena.txt
│   │   ├── elena_pubkey.asc
│   │   ├── lab1_summary.json
│   │   ├── rfc4880_packets_dump.txt
│   │   └── verificacion_elena.log
│   ├── lab2_smime/
│   │   ├── ca_with_crl.pem
│   │   ├── carlos.crt
│   │   ├── carlos.csr
│   │   ├── cms_asn1_structure.txt
│   │   ├── elena.crt
│   │   ├── elena.csr
│   │   ├── hospital_root.crl
│   │   ├── lab2_summary.json
│   │   ├── mensaje_descifrado_firmado.eml
│   │   ├── mensaje_firmado.eml
│   │   ├── mensaje_smime_original.txt
│   │   ├── mensaje_verificado_final.txt
│   │   ├── openssl_smime.cnf
│   │   ├── root_ca.crt
│   │   └── sobre_digital_smime.eml
│   ├── lab3_redteam/
│   │   ├── correo_clinico_confidencial.gpg
│   │   ├── correo_manipulado_efail.gpg
│   │   ├── lab3_summary.json
│   │   ├── mallory_spoofed_carlos.asc
│   │   └── sobre_digital_smime.der
│   └── lab4_benchmark/
│       ├── bench_signer.crt
│       ├── bench_signer.csr
│       └── benchmark_results.json
├── evidencias/
│   ├── evidencia_1_benchmark_openpgp_vs_smime.png
│   ├── evidencia_2_diseccion_paquetes_rfc4880_cms.png
│   └── evidencia_3_auditoria_redteam_efail_clamav.png
└── laboratorio/
    ├── 01_openpgp_gnupg_lab.py
    ├── 02_smime_pki_lab.py
    ├── 03_redteam_auditoria_ataques.py
    ├── 04_benchmark_y_evidencias.py
    └── run_all_tests.py
```

### 1. Documentación Oficial y Presentación

| Archivo | Descripción |
| :--- | :--- |
| `ST-3-CAI4-Informe.pdf` / `ST-3-CAI4-Informe.md` | **Informe Técnico Principal** (**9 páginas A4**, dentro del límite normativo de 15 páginas para revisión por pares del Cluster). Desarrolla los fundamentos del Sobre Digital, el marco legal español/europeo (Art. 18 CE, Art. 197.1 CP, RGPD y ENS), la ejecución de los 4 laboratorios, el análisis crítico de vulnerabilidades y la matriz de decisión para el CISO. |
| `ST-3-CAI4-Presentacion.pdf` / `ST-3-CAI4-Presentacion.html` | **Presentación Oficial para Exposición en Clase** en formato panorámico 16:9 (**10 diapositivas**) con escaleta de ponentes y métricas clave de los experimentos. |
| `ST-3-CAI4-Anexos.pdf` / `ST-3-CAI4-Anexos.md` | **Anexos de Referencia Técnica** (separados del documento principal conforme a la normativa de la CAI-4) con la traza completa de ejecución y los volcados íntegros de paquetes RFC 4880 (`gpg --list-packets -vv`) y estructuras ASN.1 CMS (`openssl cms -cmsout -print`). |
| `ST-3-CAI4.zip` | **Paquete Comprimido Oficial de Entrega** generado dentro de `ST-3-CAI4/` (contiene informes, presentación, anexos, scripts de laboratorio, evidencias PNG y artefactos limpios, excluyendo `.git/`, cachés, claves privadas efímeras, binarios EICAR y payloads temporales de benchmark). |

### 2. Laboratorio Práctico Automatizado (`laboratorio/`)

Todos los experimentos se ejecutan de forma autónoma sobre un escenario clínico realista (*Dr. Carlos Mendoza* &rarr; *Dra. Elena Vázquez*, *Hospital Universitario US*) utilizando los binarios nativos del sistema (`gpg` y `openssl`):

* **`laboratorio/run_all_tests.py`**: Orquestador maestro que ejecuta secuencialmente los 4 laboratorios en menos de 10 segundos y consolida todos los resultados, tiempos, entropías y trazas en `artefactos/resultados_laboratorio_cai4.json`.
* **`laboratorio/01_openpgp_gnupg_lab.py`**: Implementa el ciclo de vida completo en **GnuPG (OpenPGP)**:
  * Genera anillos aislados (`GNUPGHOME`) con pares de Curvas Elípticas (`Ed25519` para firma/certificación + `Cv25519` para cifrado ECDH) y una clave `RSA-3072` para comparar tiempos reales de generación.
  * Exporta las claves públicas en ASCII Armor (`.asc`) y realiza la firma cruzada de claves en la **Web of Trust** (`--quick-sign-key`).
  * Construye el Sobre Digital (`--sign --encrypt`, `AES256`, `SHA512`, `ZLIB`), disecciona los 6 paquetes RFC 4880 mediante `gpg --list-packets -vv`, descifra/verifica en el receptor comprobando igualdad bit a bit, y simula el compromiso de clave importando el certificado de revocación (`carlos_revocation_cert.asc`, estado `pub:r:`).
* **`laboratorio/02_smime_pki_lab.py`**: Implementa la infraestructura **PKI X.509v3 y S/MIME CMS**:
  * Despliega una Autoridad de Certificación Raíz corporativa (`Hospital US Corporate Root CA`, `RSA-3072`) y emite certificados de usuario con las extensiones críticas `emailProtection` y `nonRepudiation`.
  * Aplica el patrón `Sign-then-Encrypt` con `openssl cms` (`-sign` SHA-256 + `-encrypt` AES-256-CBC), inspecciona la estructura ASN.1 `CMS_ContentInfo` (`-cmsout -print`), descifra y valida la cadena de confianza contra la Root CA.
  * Revoca el certificado del emisor, genera la lista **CRL (`hospital_root.crl`)** y verifica el rechazo inmediato mediante `openssl cms -verify -crl_check`.
* **`laboratorio/03_redteam_auditoria_ataques.py`**: Ejecuta **4 pruebas de auditoría Red Team y defensas Blue Team**:
  1. **Sniffing SMTP, Entropía de Shannon y Fuga de Cabeceras:** Mide la entropía en bits/byte del texto plano frente a OpenPGP binario (`.gpg`) y S/MIME DER (`.der`), comprobando la ausencia de términos clínicos sensibles en el cuerpo cifrado y evidenciando la necesidad de *Protected Headers / Memory Hole* para proteger `Subject:`.
  2. **Suplantación de Identidad (*Key Spoofing*) en Web of Trust:** El adversario *Mallory* genera una clave con el mismo nombre y correo del emisor; se verifica que `gpg --trust-model pgp` rechaza cifrar hacia la clave suplantada no firmada (`Unusable public key`).
  3. **Maleabilidad Criptográfica / Vector EFAIL (`CVE-2017-17688`):** Altera 1 byte del paquete cifrado `SEIPD` y comprueba cómo la protección **MDC (Tag 19)** de GnuPG detecta la manipulación y aborta el descifrado.
  4. **Malware Cifrado + Hook Post-Descifrado ClamAV:** Cifra la cadena de prueba antivirus estándar **EICAR**, demuestra la ceguera del Gateway SMTP perimetral sobre tráfico cifrado (`0%` detección en tránsito) y neutraliza la amenaza tras el descifrado mediante un *hook* antivirus compatible con **ClamAV** (`clamscan` si está instalado o motor de firmas SHA-256/EICAR).
* **`laboratorio/04_benchmark_y_evidencias.py`**: Realiza el *benchmarking* empírico sobre payloads de **10 KB, 100 KB, 1.000 KB (1 MB) y 5.000 KB (5 MB)**:
  * Mide latencias de firma+cifrado y descifrado+verificación entre OpenPGP (`ECC + AES-256 + ZLIB`) y S/MIME (`RSA-3072 + AES-256-CBC`).
  * Cuantifica la expansión de tamaño (*overhead*) comparando OpenPGP con `ZLIB`, OpenPGP sin compresión (`--compress-algo none`) y la doble codificación Base64 de S/MIME (`Sign+Encrypt`).
  * Genera automáticamente las 3 figuras de alta resolución en `evidencias/`.

### 3. Generadores, Evidencias y Artefactos

* **`generate_pdf.py`**: Compila `ST-3-CAI4-Informe.md` y `ST-3-CAI4-Anexos.md` a PDF usando `markdown` + `brave --headless` (con diagramas vectoriales HTML/CSS embebidos y verificación automática de que el informe principal no exceda las 15 páginas).
* **`generate_presentation.py`**: Genera `ST-3-CAI4-Presentacion.html` y su versión `ST-3-CAI4-Presentacion.pdf` (10 diapositivas 16:9).
* **`evidencias/`**: Contiene las 3 imágenes PNG generadas por el Lab 4:
  * `evidencia_1_benchmark_openpgp_vs_smime.png`
  * `evidencia_2_diseccion_paquetes_rfc4880_cms.png`
  * `evidencia_3_auditoria_redteam_efail_clamav.png`
* **`artefactos/`**: Almacena el log consolidado (`auditoria_completa_cai4.log`), el resumen JSON (`resultados_laboratorio_cai4.json`), los mensajes `.asc` / `.eml` / `.txt` y los volcados RFC 4880 / ASN.1. *(Nota: por seguridad e higiene del repositorio, los keyrings temporales, claves privadas `.key`, bases de datos `ca_db/`, binarios EICAR y ficheros de benchmark de hasta 9 MB se excluyen en `.gitignore` y se regeneran localmente al ejecutar el laboratorio).*

---

## Cómo Probar el Funcionamiento (Guía Paso a Paso)

### Requisitos del Sistema

Probado en Linux con las siguientes herramientas en `PATH`:
* **GnuPG** (`gpg` >= 2.4)
* **OpenSSL** (`openssl` >= 3.0 / 4.x)
* **Python 3** (`python3`) con las librerías `matplotlib` y `numpy` (para `04_benchmark_y_evidencias.py`).
* *(Opcional, solo para recompilar PDFs)*: librería Python `markdown`, navegador `brave` y `pdfinfo`.
* *(Opcional)*: `clamscan` (ClamAV nativo; si no está instalado, el Lab 3 emplea automáticamente el *hook* compatible de firmas SHA-256/EICAR).

### Paso 1: Clonar el Repositorio

```bash
git clone https://github.com/luiguiram/CAI4-OpenPGP-SMIME.git
cd CAI4-OpenPGP-SMIME
```

### Paso 2: Ejecutar Toda la Suite de Pruebas Automáticas

Un único comando ejecuta los 4 laboratorios en orden, regenera todos los artefactos criptográficos y actualiza las 3 figuras PNG de `evidencias/`:

```bash
python3 laboratorio/run_all_tests.py
```

#### Salida Esperada (Verificación de Éxito)

Al finalizar (en unos 5–10 segundos), la consola mostrará el estado verificado de cada fase:
* **`[LAB 1]`**:
  * Generación ECC (`Ed25519/Cv25519`) más rápida que `RSA-3072`.
  * `Integridad extremo a extremo verificada: True`
  * `Estado de clave tras importar certificado de revocación (pub:r:): Revocada=True`
* **`[LAB 2]`**:
  * `Verificación S/MIME previa a revocación: CMS Verification successful`
  * `Bloqueo tras revocación por CRL X.509: True (... Verify error: certificate revoked)`
* **`[LAB 3]`**:
  * Entropía de Shannon: texto plano (~5,36 b/B con `2/3` términos filtrados) vs OpenPGP (~7,77 b/B, `0/3` fugas) y S/MIME (~7,95 b/B, `0/3` fugas).
  * `Bloqueo de clave suplantada no firmada en Web of Trust (--trust-model pgp): True`
  * `Detección y aborto por paquete MDC (Tag 19 SEIPD) ante modificación de 1 byte: True`
  * `Detección en Gateway SMTP Perimetral (tráfico cifrado): False` y `Detección en Hook Post-Descifrado Endpoint (ClamAV): True`
* **`[LAB 4]`**:
  * Tiempos y tamaños para `10 KB`, `100 KB`, `1000 KB` y `5000 KB`, finalizando con `[ÉXITO TOTAL] SUITE COMPLETA CAI-4 EJECUTADA Y VERIFICADA.`

### Paso 3: Ejecutar Laboratorios de Forma Individual (Opcional)

Si deseas lanzar los módulos por separado, ten en cuenta que **`03` y `04` reutilizan los anillos y certificados creados por `01` y `02`**, por lo que deben ejecutarse en secuencia:

```bash
python3 laboratorio/01_openpgp_gnupg_lab.py
python3 laboratorio/02_smime_pki_lab.py
python3 laboratorio/03_redteam_auditoria_ataques.py
python3 laboratorio/04_benchmark_y_evidencias.py
```

### Paso 4: Inspeccionar Resultados y Recompilar Documentación (Opcional)

* **Resumen JSON consolidado:** `cat artefactos/resultados_laboratorio_cai4.json`
* **Disección de paquetes OpenPGP (RFC 4880):** `cat artefactos/lab1_openpgp/rfc4880_packets_dump.txt`
* **Estructura ASN.1 S/MIME (PKCS#7/CMS):** `cat artefactos/lab2_smime/cms_asn1_structure.txt`
* **Recompilar Informe PDF, Anexos PDF y Presentación 16:9:**

```bash
python3 generate_pdf.py
python3 generate_presentation.py
```

* **Regenerar el paquete comprimido oficial `ST-3-CAI4/ST-3-CAI4.zip`** (ejecutar desde el directorio padre `CAI4/` para incluir la carpeta raíz `ST-3-CAI4/` limpia):

```bash
cd ..
rm -f ST-3-CAI4/ST-3-CAI4.zip
zip -r ST-3-CAI4/ST-3-CAI4.zip ST-3-CAI4 \
  -x "ST-3-CAI4/.git/*" "ST-3-CAI4/ST-3-CAI4.zip" "*/__pycache__/*" "*.pyc" \
     "ST-3-CAI4/_temp_*.html" "ST-3-CAI4/artefactos/lab1_openpgp/keyring_*/*" \
     "ST-3-CAI4/artefactos/lab2_smime/*.key" "ST-3-CAI4/artefactos/lab2_smime/ca_db/*" \
     "ST-3-CAI4/artefactos/lab3_redteam/keyring_*/*" "ST-3-CAI4/artefactos/lab3_redteam/*.bin" \
     "ST-3-CAI4/artefactos/lab3_redteam/*.bin.asc" "ST-3-CAI4/artefactos/lab4_benchmark/*.key" \
     "ST-3-CAI4/artefactos/lab4_benchmark/payload_*"
```
