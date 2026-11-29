# Departamento de Lenguajes y Sistemas Informáticos
### E.T.S. Ingeniería Informática — Universidad de Sevilla
**Asignatura:** Seguridad en Sistemas Informáticos y en Internet (Curso Académico 2026 / 2027)

---

# ANEXOS DE REFERENCIA TÉCNICA — CAI 4 (GNUPG / OPENPGP vs. S/MIME)
## Volcados Forenses RFC 4880, Estructuras ASN.1 CMS/PKCS#7, Artefactos Criptográficos y Trazas Completas del Laboratorio

> [!NOTE]
> **Nota Normativa (CAI-4):** Conforme a las instrucciones oficiales de la actividad (`CAI-4_2627.pdf`), *"El documento/informe a revisar debe tener un máximo de 15 páginas. Se pueden presentar anexos no incluidos en este límite, pero sólo como referencias, no como parte del trabajo principal"*. El presente documento recoge como referencia las trazas completas, bloques ASCII-Armored y volcados ASN.1 generados por el **Security Team 3 (Kleber Leonardo de Carvalho, Paula Benítez y Luigui Juan Guillermo Ramos)**.

---

## Anexo A. Traza Completa de Ejecución del Orquestador (`auditoria_completa_cai4.log`)

```text
========================================================================================
[LAB 1] INICIANDO LABORATORIO PRÁCTICO DE GNUPG (OpenPGP - RFC 4880 / RFC 9580)
========================================================================================
[1/6] Generando anillos de claves asimétricas (ECC Ed25519/Cv25519 y RSA-3072)...
      -> Fingerprint Carlos (Emisor):   17163393CD19842EC1DF121DA814F04A062897B3
      -> Fingerprint Elena (Receptora): 0131EE2ECB17928CA60F73842969DBA2D3F9C957
      -> Tiempo gen. ECC (Ed25519/Cv25519): 42.83 ms vs RSA-3072: 214.58 ms
[2/6] Exportando claves públicas ASCII-Armored y estableciendo Red de Confianza (Web of Trust)...
[3/6] Construyendo Sobre Digital OpenPGP (Compresión ZLIB + Firma SHA-512 + Cifrado AES-256 + ECDH)...
[4/6] Inspeccionando estructura interna de paquetes RFC 4880 (PKESK, SEIPD, One-Pass-Sig, Compressed, MDC)...
[5/6] Descifrando Sobre Digital y verificando autenticidad e integridad en el receptor...
[6/6] Simulando compromiso de clave privada y emitiendo Certificado de Revocación OpenPGP...
      -> Integridad extremo a extremo verificada: True
      -> Estado de clave tras importar certificado de revocación (pub:r:): Revocada=True
[OK] LABORATORIO 1 (OpenPGP / GnuPG) COMPLETADO CON ÉXITO.

========================================================================================
[LAB 2] INICIANDO LABORATORIO PRÁCTICO DE S/MIME Y PKI X.509v3 (PKCS#7 / CMS)
========================================================================================
[1/5] Desplegando Jerarquía PKI X.509v3 (Root CA Hospitalaria y Certificados S/MIME)...
      -> Jerarquía PKI X.509v3 y certificados S/MIME emitidos en 549.29 ms
[2/5] Firmando digitalmente (SHA-256) y cifrando en Sobre Digital S/MIME CMS (AES-256-CBC)...
[3/5] Extrayendo estructura ASN.1 del Sobre Digital PKCS#7/CMS (EnvelopedData & SignedData)...
[4/5] Descifrando Sobre Digital con clave privada de Elena y validando firma contra Root CA...
[5/5] Revocando certificado X.509 de Carlos en la CA y verificando rechazo inmediato por CRL...
      -> Verificación S/MIME previa a revocación: CMS Verification successful
      -> Bloqueo tras revocación por CRL X.509:   True (Verify error: certificate revoked)
[OK] LABORATORIO 2 (S/MIME & PKI X.509v3) COMPLETADO CON ÉXITO.

========================================================================================
[LAB 3] INICIANDO AUDITORÍA RED TEAM / BLUE TEAM SOBRE OPENPGP Y S/MIME
========================================================================================
[1/4] Auditoría 3.1: Sniffing en tránsito SMTP, Entropía de Shannon y Fuga de Cabeceras...
      -> Entropía Texto Plano: 5.356 bits/byte (Fugas cuerpo=2/3)
      -> Entropía OpenPGP Bin: 7.770 bits/byte (Fugas cuerpo=0/3)
      -> Entropía S/MIME DER:  7.948 bits/byte (Fugas cuerpo=0/3)
[2/4] Auditoría 3.2: Ataque de Suplantación (Key Spoofing) por Mallory contra Web of Trust...
      -> Bloqueo de clave suplantada no firmada en Web of Trust (--trust-model pgp): True
[3/4] Auditoría 3.3: Simulación de Ataque de Maleabilidad (Bit-Flipping / EFAIL) y Detección MDC...
      -> Detección y aborto por paquete MDC (Tag 19 SEIPD) ante modificación de 1 byte: True
[4/4] Auditoría 3.4: Evasión de Gateway por Malware Cifrado y Mitigación Endpoint (ClamAV Hook)...
      -> Detección en Gateway SMTP Perimetral (tráfico cifrado): False (Evasión del 100%)
      -> Detección en Hook Post-Descifrado Endpoint (ClamAV):    True (Amenaza neutralizada)
[OK] LABORATORIO 3 (Auditoría Red Team & Defensas Blue Team) COMPLETADO CON ÉXITO.

========================================================================================
[LAB 4] EJECUTANDO BENCHMARKING CRIPTOGRÁFICO Y GENERANDO EVIDENCIAS VISUALES
========================================================================================
[1/2] Midiendo tiempos de Firma+Cifrado, Descifrado+Verificación y Overhead (OpenPGP vs S/MIME)...
      -> [  10 KB] OpenPGP: Enc=  5.67ms Dec=  6.75ms | S/MIME: Enc= 12.97ms Dec= 10.43ms
      -> [ 100 KB] OpenPGP: Enc=  7.17ms Dec= 12.27ms | S/MIME: Enc= 18.77ms Dec= 19.23ms
      -> [1000 KB] OpenPGP: Enc= 17.90ms Dec= 10.69ms | S/MIME: Enc= 19.26ms Dec= 22.57ms
      -> [5000 KB] OpenPGP: Enc= 25.46ms Dec= 15.99ms | S/MIME: Enc= 47.63ms Dec= 58.58ms
[OK] LABORATORIO 4 Y EVIDENCIAS VISUALES GENERADAS CON ÉXITO.
```

---

## Anexo B. Volcado Íntegro de Paquetes RFC 4880 del Sobre Digital OpenPGP (`gpg --list-packets -vv`)

```text
gpg: enabled compatibility flags:
gpg: armor: BEGIN PGP MESSAGE
# off=0 ctb=84 tag=1 hlen=2 plen=94
:pubkey enc packet: version 3, algo 18, keyid 8C31DDEDE8274B11
        data: [263 bits]
        data: [392 bits]
gpg: public key is 8C31DDEDE8274B11
# off=96 ctb=d2 tag=18 hlen=2 plen=0 partial new-ctb
:encrypted data packet:
        length: unknown
        mdc_method: 2
gpg: using subkey 8C31DDEDE8274B11 instead of primary key 2969DBA2D3F9C957
gpg: encrypted with cv25519 key, ID 8C31DDEDE8274B11, created 2026-11-20
      "Dra. Elena Vazquez (Laboratorio Genetica) <evazquez@hospital-us.es>"
gpg: public key encrypted data: good DEK
gpg: AES256.CFB encrypted data
# off=117 ctb=a3 tag=8 hlen=1 plen=0 indeterminate
:compressed packet: algo=2
# off=119 ctb=90 tag=4 hlen=2 plen=13
:onepass_sig packet: keyid A814F04A062897B3
        version 3, sigclass 0x00, digest 10, pubkey 22, last=1
# off=134 ctb=ad tag=11 hlen=3 plen=821
:literal data packet:
        mode b (62), created 1795170150, name="correo_clinico_confidencial.txt",
        raw data: 784 bytes
# off=958 ctb=88 tag=2 hlen=2 plen=117
:signature packet: algo 22, keyid A814F04A062897B3
        version 4, created 1795170150, md5len 0, sigclass 0x00
        digest algo 10, begin of digest ad ec
        hashed subpkt 33 len 21 (issuer fpr v4 17163393CD19842EC1DF121DA814F04A062897B3)
        hashed subpkt 2 len 4 (sig created 2026-11-20)
        subpkt 16 len 8 (issuer key ID A814F04A062897B3)
        data: [255 bits]
        data: [256 bits]
gpg: decryption okay
gpg: Signature made Fri Nov 20 11:22:30 2026 CET
gpg:                using EDDSA key 17163393CD19842EC1DF121DA814F04A062897B3
gpg: Good signature from "Dr. Carlos Mendoza (Direccion Medica) <cmendoza@hospital-us.es>" [full]
```

---

## Anexo C. Estructura ASN.1 del Sobre Digital S/MIME (`openssl cms -cmsout -print`)

```text
CMS_ContentInfo: 
  contentType: pkcs7-envelopedData (1.2.840.113549.1.7.3)
  d.envelopedData: 
    version: 0
    originatorInfo: <ABSENT>
    recipientInfos:
      d.ktri: 
        version: 0
        d.issuerAndSerialNumber: 
          issuer: C=ES, ST=Sevilla, O=Hospital Universitario US, CN=Hospital US Corporate Root CA
          serialNumber: 4097
        keyEncryptionAlgorithm: 
          algorithm: rsaEncryption (1.2.840.113549.1.1.1)
          parameter: NULL
        encryptedKey: 
          0000 - 20 a7 b3 35 b1 58 60 01-c0 21 ae fd a1 f6 47    ..5.X`..!....G
          000f - ea 38 c5 95 90 fd 62 a9-ef 19 51 70 c1 e1 b8   .8....b...Qp...
          001e - 14 d9 6d 32 ae 11 1f 79-dd 27 20 81 af 26 79   ..m2...y.' ..&y
          [...]
    encryptedContentInfo: 
      contentType: pkcs7-data (1.2.840.113549.1.7.1)
      contentEncryptionAlgorithm: 
        algorithm: aes-256-cbc (2.16.840.1.101.3.4.1.42)
        parameter: OCTET STRING:
          0000 - 10 8c 63 1d 9a 88 d4 a6-a4 f2 0b 5d ec d6 26   ..c........]..&
          000f - 19                                             .
      encryptedContent: 
        0000 - a2 17 5b c2 1b 92 40 07-08 bb 2e c1 4e 1a 96   ..[...@.....N..
        000f - d6 8c 0f 94 5b 24 c7 52-06 c4 cc 97 ba 19 b9   ....[$.R.......
```
