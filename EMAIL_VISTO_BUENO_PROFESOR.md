# Borrador de Correo Electrónico para Solicitar el Visto Bueno al Profesor de Teoría (CAI-4)

**Para:** Profesor de Teoría — Seguridad en Sistemas Informáticos y en Internet (`lsi@lsi.us.es` / correo del profesor de teoría)  
**Asunto:** `[SSII - CAI 4] Solicitud de visto bueno de herramienta: GnuPG (OpenPGP) vs. S/MIME — Security Team 3 (Grupo 3)`

---

Estimado profesor,

Le escribimos en nombre del **Security Team 3 (Grupo 3)**, integrado por:
* **Kleber Leonardo de Carvalho**
* **Paula Benítez**
* **Luigui Juan Guillermo Ramos**

Siguiendo las indicaciones de la **CAI-4 (Trabajo sobre Seguridad para Exponer en Clase)**, nos ponemos en contacto con usted para comunicarle nuestra propuesta de herramienta y solicitar su visto bueno:

* **Herramienta / Estándares seleccionados:** **GnuPG (OpenPGP - RFC 4880 / RFC 9580) en contraste práctico con S/MIME (OpenSSL CMS / PKCS#7 - RFC 8551)**, vinculados directamente con los contenidos del **Tema 2 (Integridad y Firma Digital)** y **Tema 3 (Confidencialidad de la Información — Parte 4: Protocolos Seguros y Correo Electrónico)**.
* **Enfoque del trabajo práctico desarrollado:**
  1. **Laboratorio de Criptografía Híbrida y Sobre Digital:** Generación y comparativa empírica de claves de Curvas Elípticas (`Ed25519/Cv25519`) frente a `RSA-3072`, disección de paquetes binarios RFC 4880 (`PKESK`, `SEIPD`, `One-Pass-Sig`, `Compressed ZLIB`, `MDC Tag 19`) y estructuras ASN.1 de S/MIME (`pkcs7-envelopedData` y `multipart/signed`).
  2. **Modelos de Confianza y Gestión de Crisis:** Contraste práctico entre la Red de Confianza descentralizada (*Web of Trust* y certificados de revocación `.rev` en GnuPG) y una jerarquía PKI X.509v3 corporativa con revocación mediante listas **CRL (`-crl_check`)**.
  3. **Auditoría Red Team / Blue Team:** Demostración práctica de cuatro vectores reales comentados en las transparencias de la asignatura:
     * Sniffing de tráfico SMTP, cálculo de entropía de Shannon y fuga de metadatos en cabeceras (`Subject:`) frente a *Protected Headers / Memory Hole*.
     * Ataque de suplantación de identidad (*Key Spoofing*) en la *Web of Trust*.
     * Ataque de maleabilidad criptográfica / vector **EFAIL (CVE-2017-17688)** y su mitigación mediante el paquete **MDC (Tag 19) / AEAD**.
     * Evasión de pasarelas antivirus perimetrales mediante malware cifrado en correo (prueba EICAR) y su mitigación mediante un *hook* post-descifrado compatible con **ClamAV** (tal como se propone en la transparencia 17 del Tema 3 Parte 4).
  4. **Benchmarking Cuantitativo:** Medición de latencia y sobrecarga de tamaño (*overhead* de doble Base64 en S/MIME frente a compresión previa ZLIB en OpenPGP) con payloads desde 10 KB hasta 5 MB.

Quedamos a su disposición por si considera oportuno algún ajuste en el alcance y a la espera de su visto bueno.

Un cordial saludo,

**Security Team 3 (Grupo 3)**  
Kleber Leonardo de Carvalho · Paula Benítez · Luigui Juan Guillermo Ramos  
*Seguridad en Sistemas Informáticos y en Internet — E.T.S. Ingeniería Informática (Universidad de Sevilla)*
