package com.cecurity.verifier;

import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.util.Store;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.file.Files;
import java.security.*;
import java.security.cert.*;
import java.util.*;

/**
 * Core verification engine.
 *
 * Steps performed:
 *   1. Load and decode the detached signature (DER / PEM auto-detect)
 *   2. Parse as CMS SignedData; fall back to raw detached signature
 *   3. Cryptographic verification of the signature value
 *   4. Build the certification path (PKIX)
 *   5. Validate the path with CertPathValidator (incl. revocation if enabled)
 *   6. Per-certificate revocation check (OCSP preferred, CRL fallback)
 *   7. Populate and return a {@link VerificationReport}
 */
public class SignatureVerifier {

    private static final Logger log = LoggerFactory.getLogger(SignatureVerifier.class);

    private final SignatureVerificationConfig config;
    private final VerificationReport          report = new VerificationReport();

    public SignatureVerifier(SignatureVerificationConfig config) {
        this.config = config;
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  Public entry point
    // ─────────────────────────────────────────────────────────────────────────

    public VerificationReport verify() {
        try {
            byte[] documentBytes  = Files.readAllBytes(config.getDocumentFile().toPath());
            byte[] signatureBytes = Files.readAllBytes(config.getSignatureFile().toPath());

            // Detect PEM wrapper and decode
            signatureBytes = normaliseToDer(signatureBytes);

            // Try CMS/PKCS#7 first
            CMSSignedData cmsSignedData = parseCms(signatureBytes, documentBytes);

            if (cmsSignedData != null) {
                verifyCms(cmsSignedData, documentBytes);
            } else {
                // Fallback: treat as raw signature (not a CMS container)
                verifyRaw(signatureBytes, documentBytes);
            }

        } catch (Exception e) {
            log.error("Fatal verification error: {}", e.getMessage(), e);
            report.setOverallError(e.getMessage());
            report.setSignatureFormatValid(false);
            report.setSignatureCryptographicValid(false);
            report.setCertChainValid(false);
        }
        return report;
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  CMS / PKCS#7 path
    // ─────────────────────────────────────────────────────────────────────────

    private CMSSignedData parseCms(byte[] sigBytes, byte[] docBytes) {
        try {
            // Detached = content NOT embedded, we supply it via CMSProcessableByteArray
            CMSProcessableByteArray content = new CMSProcessableByteArray(docBytes);
            CMSSignedData cms = new CMSSignedData(content, sigBytes);
            report.setSignatureFormat("CMS/PKCS#7 (detached)");
            report.setSignatureFormatValid(true);
            report.addCheck("Signature format", true, "CMS/PKCS#7 structure parsed successfully");
            return cms;
        } catch (CMSException e) {
            log.warn("Not a CMS/PKCS#7 container ({}), will try raw.", e.getMessage());
            report.setSignatureFormat("RAW (detached)");
            return null;
        }
    }

    private void verifyCms(CMSSignedData cms, byte[] documentBytes) throws Exception {

        Store<X509CertificateHolder> embeddedCerts = cms.getCertificates();
        Collection<SignerInformation> signers      = cms.getSignerInfos().getSigners();

        if (signers.isEmpty()) {
            throw new IllegalStateException("CMS container contains no SignerInfo blocks.");
        }

        JcaX509CertificateConverter certConverter =
            new JcaX509CertificateConverter().setProvider("BC");

        // Collect all certificates: embedded + extra (if provided)
        List<X509Certificate> allCerts = new ArrayList<>();
        @SuppressWarnings("unchecked")
        Collection<X509CertificateHolder> embeddedMatches =
            (Collection<X509CertificateHolder>) embeddedCerts.getMatches(null);
        for (X509CertificateHolder h : embeddedMatches) {
            allCerts.add(certConverter.getCertificate(h));
        }
        if (config.getExtraCertsFile() != null) {
            allCerts.addAll(CertificateLoader.loadPemCertificates(config.getExtraCertsFile()));
        }

        // ── Verify each SignerInfo ────────────────────────────────────────────
        for (SignerInformation signer : signers) {

            // 1. Find matching certificate by SignerId
            X509Certificate signerCert = findSignerCert(signer.getSID(), allCerts, certConverter, embeddedCerts);
            if (signerCert == null) {
                report.addCheck("Signer certificate lookup", false,
                    "No certificate matching SignerId " + signer.getSID());
                report.setSignatureCryptographicValid(false);
                continue;
            }
            report.setSignerCertificate(signerCert);
            report.setSignatureAlgorithm(signer.getEncryptionAlgOID());
            report.setDigestAlgorithm(signer.getDigestAlgOID());

            log.info("Signer DN   : {}", signerCert.getSubjectX500Principal());
            log.info("Sig algorithm : {}", signer.getEncryptionAlgOID());
            log.info("Digest alg    : {}", signer.getDigestAlgOID());

            // 2. Cryptographic verification
            boolean cryptoOk;
            try {
                cryptoOk = signer.verify(
                    new JcaSimpleSignerInfoVerifierBuilder()
                        .setProvider("BC")
                        .build(signerCert)
                );
            } catch (CMSException | OperatorCreationException e) {
                cryptoOk = false;
                log.error("Crypto verification exception: {}", e.getMessage());
            }
            report.setSignatureCryptographicValid(cryptoOk);
            report.addCheck("Cryptographic signature",
                cryptoOk,
                cryptoOk ? "Signature value matches document hash" : "Signature INVALID over document");

            if (!cryptoOk) continue;   // no point validating chain for bad sig

            // 3. Signed attributes integrity (if present)
            if (signer.getSignedAttributes() != null) {
                report.addCheck("Signed attributes integrity", true,
                    "Authenticated attributes hash verified");
            }

            // 4. Validate the certificate chain
            validateChain(signerCert, allCerts);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  RAW signature path (no CMS wrapper)
    // ─────────────────────────────────────────────────────────────────────────

    private void verifyRaw(byte[] sigBytes, byte[] docBytes) throws Exception {
        report.setSignatureFormatValid(true);
        report.addCheck("Signature format", true, "RAW detached signature (no CMS wrapper)");

        // Without CMS we have no embedded signer certificate.
        // Require --extra-certs to contain signer + chain.
        if (config.getExtraCertsFile() == null) {
            throw new IllegalArgumentException(
                "RAW signature detected but no --extra-certs supplied. " +
                "Cannot identify signer certificate.");
        }

        List<X509Certificate> certs =
            CertificateLoader.loadPemCertificates(config.getExtraCertsFile());

        if (certs.isEmpty()) {
            throw new IllegalArgumentException("--extra-certs file contains no valid certificates.");
        }

        // Heuristic: first cert is the signer
        X509Certificate signerCert = certs.get(0);
        report.setSignerCertificate(signerCert);

        // Try common algorithms
        String[] algorithms = {"SHA256withRSA", "SHA384withRSA", "SHA512withRSA",
                               "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA",
                               "SHA256withDSA", "SHA1withRSA"};

        boolean cryptoOk = false;
        String matchedAlg = null;
        for (String alg : algorithms) {
            try {
                Signature sig = Signature.getInstance(alg, "BC");
                sig.initVerify(signerCert.getPublicKey());
                sig.update(docBytes);
                if (sig.verify(sigBytes)) {
                    cryptoOk   = true;
                    matchedAlg = alg;
                    break;
                }
            } catch (Exception ignored) { /* try next */ }
        }

        if (matchedAlg != null) {
            report.setSignatureAlgorithm(matchedAlg);
        }

        report.setSignatureCryptographicValid(cryptoOk);
        report.addCheck("Cryptographic signature (raw)",
            cryptoOk,
            cryptoOk ? "Valid with algorithm " + matchedAlg : "No matching algorithm found");

        if (cryptoOk) {
            validateChain(signerCert, certs);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  PKIX chain validation
    // ─────────────────────────────────────────────────────────────────────────

    private void validateChain(X509Certificate signerCert,
                                List<X509Certificate> availableCerts) throws Exception {

        // 1. Build trust anchors from trust store (or JVM cacerts)
        Set<TrustAnchor> trustAnchors = TrustStoreLoader.loadTrustAnchors(
            config.getTrustStoreFile(),
            config.getTrustStorePassword()
        );

        // 2. Build ordered chain: signer → intermediates → root
        List<X509Certificate> orderedChain =
            ChainBuilder.buildChain(signerCert, availableCerts, trustAnchors);

        log.info("Certificate chain ({} cert(s)):", orderedChain.size());
        for (int i = 0; i < orderedChain.size(); i++) {
            log.info("  [{}] {}", i, orderedChain.get(i).getSubjectX500Principal());
        }

        // 3. Add chain entries to report
        populateChainReport(orderedChain, trustAnchors);

        // 4. PKIX path validation
        boolean pkixOk = runPkixValidation(signerCert, orderedChain, trustAnchors, availableCerts);
        report.setCertChainValid(pkixOk);
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  PKIX validation (CertPathValidator)
    // ─────────────────────────────────────────────────────────────────────────

    private boolean runPkixValidation(X509Certificate signerCert,
                                       List<X509Certificate> chain,
                                       Set<TrustAnchor> trustAnchors,
                                       List<X509Certificate> extraCerts) {

        try {
            CertPathBuilder   builder   = CertPathBuilder.getInstance("PKIX", "BC");
            CertPathValidator validator = CertPathValidator.getInstance("PKIX", "BC");

            // Intermediate cert store (for path building)
            CertStore intermediateStore = CertStore.getInstance(
                "Collection",
                new CollectionCertStoreParameters(extraCerts),
                "BC"
            );

            PKIXBuilderParameters params = new PKIXBuilderParameters(
                trustAnchors,
                new X509CertSelector() {{ setCertificate(signerCert); }}
            );
            params.addCertStore(intermediateStore);
            params.setRevocationEnabled(config.isRevocationEnabled());
            params.setDate(new Date());

            // When revocation is enabled, use OCSP/CRL
            if (config.isRevocationEnabled()) {
                Security.setProperty("ocsp.enable", "true");
                System.setProperty("com.sun.security.enableCRLDP", "true");
            }

            PKIXCertPathBuilderResult buildResult =
                (PKIXCertPathBuilderResult) builder.build(params);

            PKIXCertPathValidatorResult validResult =
                (PKIXCertPathValidatorResult) validator.validate(
                    buildResult.getCertPath(), params);

            String anchorDN = validResult.getTrustAnchor()
                                         .getTrustedCert()
                                         .getSubjectX500Principal()
                                         .getName();

            report.addCheck("PKIX path validation", true,
                "Chain valid. Trust anchor: " + anchorDN);

            // Validity period for each cert
            boolean timingOk = true;
            Date now = new Date();
            for (X509Certificate cert : chain) {
                try {
                    cert.checkValidity(now);
                } catch (CertificateExpiredException e) {
                    report.addCheck("Certificate validity – " + subjectCN(cert),
                        false, "EXPIRED: " + cert.getNotAfter());
                    timingOk = false;
                } catch (CertificateNotYetValidException e) {
                    report.addCheck("Certificate validity – " + subjectCN(cert),
                        false, "NOT YET VALID: " + cert.getNotBefore());
                    timingOk = false;
                }
            }
            report.setTimingValid(timingOk);

            return true;

        } catch (CertPathBuilderException e) {
            log.error("PKIX path build failed: {}", e.getMessage());
            report.addCheck("PKIX path validation", false, e.getMessage());
            return false;
        } catch (CertPathValidatorException e) {
            log.error("PKIX path validation failed: {}", e.getMessage());
            report.addCheck("PKIX path validation", false,
                e.getMessage() + " (cert index: " + e.getIndex() + ")");
            return false;
        } catch (Exception e) {
            log.error("PKIX error: {}", e.getMessage(), e);
            report.addCheck("PKIX path validation", false, e.getMessage());
            return false;
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  Populate per-certificate report entries with revocation status
    // ─────────────────────────────────────────────────────────────────────────

    private void populateChainReport(List<X509Certificate> chain,
                                      Set<TrustAnchor> trustAnchors) {

        Set<String> rootDNs = new HashSet<>();
        for (TrustAnchor ta : trustAnchors) {
            if (ta.getTrustedCert() != null) {
                rootDNs.add(ta.getTrustedCert().getSubjectX500Principal().getName());
            }
        }

        for (int i = 0; i < chain.size(); i++) {
            X509Certificate cert = chain.get(i);
            String dn = cert.getSubjectX500Principal().getName();

            String role;
            if (i == 0) {
                role = "Signer";
            } else if (rootDNs.contains(dn) || isSelfSigned(cert)) {
                role = "Root CA";
            } else {
                role = "Intermediate CA";
            }

            // Revocation check per cert (best-effort)
            String revStatus = "Not checked";
            String revMethod = "None";

            if (config.isRevocationEnabled() && i < chain.size() - 1) {
                // Root CA itself is not checked against a parent
                RevocationChecker.RevocationResult rev =
                    RevocationChecker.check(cert, chain, i);
                revStatus = rev.getStatus();
                revMethod = rev.getMethod();

                report.addCheck(
                    "Revocation [" + role + "] " + subjectCN(cert),
                    rev.isGood(),
                    revMethod + " → " + revStatus
                );
            } else if (!config.isRevocationEnabled()) {
                revStatus = "Skipped (disabled)";
                revMethod = "—";
            }

            report.addCertChainEntry(new VerificationReport.CertChainEntry(
                i, role, cert, revStatus, revMethod));
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  Helpers
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Converts PEM to DER if the input starts with "-----BEGIN".
     */
    private byte[] normaliseToDer(byte[] data) {
        String header = new String(data, 0, Math.min(data.length, 64));
        if (header.contains("-----BEGIN")) {
            try {
                // Strip PEM armor
                String pem = new String(data)
                    .replaceAll("-----BEGIN [^-]+-----", "")
                    .replaceAll("-----END [^-]+-----", "")
                    .replaceAll("\\s", "");
                return Base64.getDecoder().decode(pem);
            } catch (Exception e) {
                log.warn("PEM decode failed, using raw bytes: {}", e.getMessage());
            }
        }
        return data;
    }

    private X509Certificate findSignerCert(
            SignerId sid,
            List<X509Certificate> pool,
            JcaX509CertificateConverter conv,
            Store<X509CertificateHolder> embedded) throws Exception {

        // Try embedded store first (most efficient)
        // Store.getMatches() returns a raw Collection in some BC versions — explicit cast required
        @SuppressWarnings("unchecked")
        Collection<X509CertificateHolder> matches =
            (Collection<X509CertificateHolder>) embedded.getMatches(sid);
        for (X509CertificateHolder h : matches) {
            return conv.getCertificate(h);
        }
        // Fallback: match by issuer/serial in our pool
        for (X509Certificate cert : pool) {
            if (sid.getSerialNumber() != null &&
                sid.getIssuer()       != null) {
                if (cert.getSerialNumber().equals(sid.getSerialNumber()) &&
                    cert.getIssuerX500Principal().getName()
                        .equals(sid.getIssuer().toString())) {
                    return cert;
                }
            }
        }
        return null;
    }

    private boolean isSelfSigned(X509Certificate cert) {
        return cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal());
    }

    static String subjectCN(X509Certificate cert) {
        String dn = cert.getSubjectX500Principal().getName();
        for (String part : dn.split(",")) {
            if (part.trim().startsWith("CN=")) {
                return part.trim().substring(3);
            }
        }
        return dn.length() > 40 ? dn.substring(0, 40) + "…" : dn;
    }
}
