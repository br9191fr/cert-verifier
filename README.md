# sig-verifier — Detached Signature Verifier

A command-line tool that performs **full cryptographic verification** of detached
signatures with complete PKIX certificate chain validation (OCSP, CRL).

Two signature formats are supported:

| Format | File extension | Standard | Flag |
|--------|---------------|----------|------|
| CMS / PKCS#7 | `.p7s`, `.sig` | RFC 5652 | *(default)* |
| XAdES detached XML | `.xml`, `.xades.xml` | ETSI EN 319 132-1 | `--xades` |

---

## Build

```bash
mvn package
```

Produces `target/sig-verifier-1.0.0.jar` (fat JAR, all dependencies included).

Requirements: Java 11+, Maven 3.6+.

---

## Usage

### CMS / PKCS#7 detached signature (`.p7s`)

```bash
java -jar target/sig-verifier-1.0.0.jar \
     --document  ./infos/base.zip \
     --signature ./infos/signature.p7s \
     --extra-certs ./infos/okCAs.pem
```

```bash
java -jar target/sig-verifier-1.0.0.jar \
     --document  ./infos/base3.zip \
     --signature ./infos/signature3.p7s \
     --extra-certs ./infos/okCAs.pem
```

### XAdES detached XML signature (`.xades.xml`)

Signatures produced by the companion **xades-signer** tool:

```bash
java -jar target/sig-verifier-1.0.0.jar \
     --document  ./infos2/base.zip \
     --signature ./infos2/base.zip.xades.xml \
     --extra-certs ./infos/okCAs.pem \
     --xades
```

---

## Options

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--document` | `-d` | *(required)* | Path to the original signed document |
| `--signature` | `-s` | *(required)* | Path to the detached signature file |
| `--truststore` | `-t` | JVM cacerts | JKS/PKCS12 trust-store with trusted root CAs |
| `--truststore-password` | `-p` | `changeit` | Password for the trust-store |
| `--extra-certs` | | | PEM file with extra intermediate certificates |
| `--no-revocation` | | `false` | Disable OCSP/CRL revocation checking |
| `--xades` | | `false` | Treat the signature file as a detached XAdES XML signature |
| `--verbose` | `-v` | `false` | Print full certificate details for each chain element |

---

## Verification steps

### CMS / PKCS#7 path

1. Load and decode the detached signature (DER or PEM auto-detected).
2. Parse as CMS `SignedData`; fall back to raw detached signature if not a CMS container.
3. Cryptographic verification of the signature value over the document.
4. Signed attributes integrity check (if authenticated attributes are present).
5. Build the certification path (signer → intermediates → root).
6. PKIX path validation with `CertPathValidator`.
7. Per-certificate revocation check (OCSP preferred, CRL fallback).
8. Validity period check for every certificate in the chain.

### XAdES detached XML path

1. Parse the XML signature file (namespace-aware).
2. Extract certificates from `ds:KeyInfo/ds:X509Data/ds:X509Certificate`.
3. Register all `Id` attributes in the DOM and in the `DOMValidateContext`
   so that `#fragment` URI references resolve correctly.
4. Supply the document bytes to a custom `URIDereferencer` that serves them
   when the detached reference URI (the document filename) is resolved.
5. Unmarshal and validate the XML-DSig core signature via
   `javax.xml.crypto.dsig.XMLSignatureFactory`:
   - **SignatureValue** — cryptographic verification of the signature bytes.
   - **Document reference** — SHA-256 (or configured algorithm) digest of
     the original document matches the `ds:DigestValue` in the Reference.
   - **XAdES SignedProperties reference** — C14N exclusive digest of
     `xades:SignedProperties` matches its `ds:DigestValue`.
6. XAdES-specific checks:
   - `xades:SigningTime` — extracted and reported.
   - `xades:SigningCertificate` digest — cert hash recomputed and compared
     against the stored `ds:DigestValue`, binding the signing certificate
     cryptographically to the signature.
7. XAdES-T timestamp (if present) — parses the `xades:EncapsulatedTimeStamp`
   RFC 3161 token and reports `genTime`.
8. PKIX chain validation (same as CMS path, steps 5-8 above).

---

## Report

The tool prints a colour-coded terminal report:

```
════════════════════════════════════════════════════════════════════════
  DÉTAILED SIGNATURE VERIFICATION REPORT
════════════════════════════════════════════════════════════════════════

  ▶ SIGNATURE METADATA
  ────────────────────────────────────────────────────────────────────
    Format:                XAdES (detached XML)
    Signature algorithm:   http://www.w3.org/2001/04/xmldsig-more#rsa-sha256

  ▶ SIGNER CERTIFICATE
  ────────────────────────────────────────────────────────────────────
    Subject:               ...
    Issuer:                CN=Sectigo Public Email Protection CA R36, ...
    Valid from:            2026-06-12 02:00:00 CEST
    Valid until:           2028-06-12 01:59:59 CEST
    Key algorithm:         RSA 4096 bits

  ▶ CRYPTOGRAPHIC CHECKS
  ────────────────────────────────────────────────────────────────────
  ✔  Signature format                      XAdES/XML-DSig structure parsed successfully
  ✔  Signature value (XML-DSig)            SignatureValue cryptographically valid
  ✔  Document reference [base.zip]         Document digest matches
  ✔  XAdES SignedProperties reference      SignedProperties digest verified
  ✔  XAdES SigningTime                     2026-06-30T07:38:36Z
  ✔  XAdES signing certificate digest      Signing certificate bound by digest (SHA-256)

  ▶ CERTIFICATE CHAIN (3 certificate(s))
  ...

────────────────────────────────────────────────────────────────────────
  ✔  SIGNATURE VALID — All checks passed
════════════════════════════════════════════════════════════════════════
```

Exit code `0` = all checks passed, `1` = one or more checks failed.

---

## Dependencies

| Library | Version | Purpose |
|---------|---------|---------|
| Bouncy Castle (`bcprov-jdk18on`) | 1.84 | Cryptographic engine (RSA, ECDSA, SHA-*) |
| Bouncy Castle (`bcpkix-jdk18on`) | 1.84 | PKIX, OCSP, CRL, CMS, TSP |
| PicoCLI | 4.7.5 | Command-line argument parsing |
| SLF4J + Logback | 2.0.9 / 1.4.14 | Logging |

XML-DSig (`javax.xml.crypto.dsig`) is part of the JDK standard library
and requires no additional dependency.

---

## Source layout

```
src/main/java/com/cecurity/verifier/
├── Main.java                   CLI entry point (PicoCLI)
├── SignatureVerifier.java       CMS/PKCS#7 verification engine
├── XadesVerifier.java           XAdES XML signature verification engine
├── SignatureVerificationConfig.java  Shared immutable configuration (builder)
├── VerificationReport.java      Result model (checks, cert chain entries)
├── ReportPrinter.java           ANSI terminal report formatter
├── CertificateLoader.java       PEM multi-certificate loader
├── ChainBuilder.java            Certificate chain construction (DN walk)
├── RevocationChecker.java       OCSP (primary) + CRL (fallback) checker
└── TrustStoreLoader.java        JKS/PKCS12/cacerts trust anchor loader
```

---

## Companion tool: xades-signer

The XAdES signatures verified by this tool are produced by the **xades-signer**
project (`C:\Users\bricci\dvlpt\CFJL\2026\xades-signer`).

### Important — do not use pretty-printing

`XadesSigner.writeDocument()` **must not** enable `OutputKeys.INDENT=yes`.
The reference digests and `ds:SignedInfo` are computed on the in-memory DOM
(which has no whitespace text nodes). Enabling indentation inserts whitespace
text nodes into the serialized file; when re-parsed, those nodes change the
C14N exclusive canonical form of `xades:SignedProperties` and `ds:SignedInfo`,
invalidating every digest and the signature value itself.

The correct setting is:
```java
transformer.setOutputProperty(OutputKeys.INDENT, "no");
```

### Signing example

```bash
# Build the signer
cd ..\xades-signer
mvn package

# Sign
java -jar target\xades-signer-1.0.0.jar \
     --document     ./infos2/base.zip \
     --signing-cert ./infos2/signer.pem \
     --signing-key  ./infos2/signer.key \
     --chain-certs  ./infos2/chain.pem \
     --output       ./infos2/base.zip.xades.xml

# Verify
cd ..\cert-verifier
java -jar target\sig-verifier-1.0.0.jar \
     --document    ./infos2/base.zip \
     --signature   ./infos2/base.zip.xades.xml \
     --extra-certs ./infos/okCAs.pem \
     --xades
```

---

## Known limitations

- XAdES-T timestamp token is **reported** (genTime logged) but its signature
  is not cryptographically verified against a TSA trust store. Full XAdES-T
  verification (validating the RFC 3161 token's chain) is out of scope.
- Only the first `ds:Signature` element in the XML file is processed.
- Raw (non-CMS) detached signatures require `--extra-certs` containing the
  signer certificate as the first entry.
