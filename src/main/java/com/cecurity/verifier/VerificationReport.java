package com.cecurity.verifier;

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Result model produced by {@link SignatureVerifier}.
 * Collects every individual check so the printer can display a rich report.
 */
public final class VerificationReport {

    // ── top-level status ──────────────────────────────────────────────────────
    private boolean signatureFormatValid;
    private boolean signatureCryptographicValid;
    private boolean certChainValid;
    private boolean revocationValid   = true;   // true if checking disabled
    private boolean timingValid       = true;

    private String signatureAlgorithm;
    private String digestAlgorithm;
    private String signatureFormat;             // "CMS/PKCS#7" or "RAW"

    private String overallError;

    // ── signer info ───────────────────────────────────────────────────────────
    private X509Certificate signerCertificate;

    // ── chain ─────────────────────────────────────────────────────────────────
    private final List<CertChainEntry> certChain = new ArrayList<>();

    // ── individual check results ──────────────────────────────────────────────
    private final List<CheckResult> checks = new ArrayList<>();

    // ─────────────────────────────────────────────────────────────────────────

    public boolean isOverallValid() {
        return signatureFormatValid
            && signatureCryptographicValid
            && certChainValid
            && revocationValid
            && timingValid
            && overallError == null;
    }

    // ── mutators ──────────────────────────────────────────────────────────────
    public void addCheck(String name, boolean passed, String detail) {
        checks.add(new CheckResult(name, passed, detail));
    }

    public void addCertChainEntry(CertChainEntry e) { certChain.add(e); }

    // ── accessors ─────────────────────────────────────────────────────────────
    public boolean isSignatureFormatValid()        { return signatureFormatValid; }
    public void setSignatureFormatValid(boolean v) { signatureFormatValid = v; }

    public boolean isSignatureCryptographicValid()        { return signatureCryptographicValid; }
    public void setSignatureCryptographicValid(boolean v) { signatureCryptographicValid = v; }

    public boolean isCertChainValid()        { return certChainValid; }
    public void setCertChainValid(boolean v) { certChainValid = v; }

    public boolean isRevocationValid()        { return revocationValid; }
    public void setRevocationValid(boolean v) { revocationValid = v; }

    public boolean isTimingValid()        { return timingValid; }
    public void setTimingValid(boolean v) { timingValid = v; }

    public String getSignatureAlgorithm()            { return signatureAlgorithm; }
    public void setSignatureAlgorithm(String v)      { signatureAlgorithm = v; }

    public String getDigestAlgorithm()               { return digestAlgorithm; }
    public void setDigestAlgorithm(String v)         { digestAlgorithm = v; }

    public String getSignatureFormat()               { return signatureFormat; }
    public void setSignatureFormat(String v)         { signatureFormat = v; }

    public String getOverallError()                  { return overallError; }
    public void setOverallError(String v)            { overallError = v; }

    public X509Certificate getSignerCertificate()    { return signerCertificate; }
    public void setSignerCertificate(X509Certificate c) { signerCertificate = c; }

    public List<CertChainEntry> getCertChain()       { return Collections.unmodifiableList(certChain); }
    public List<CheckResult>    getChecks()          { return Collections.unmodifiableList(checks); }

    // ── nested models ─────────────────────────────────────────────────────────

    public static final class CheckResult {
        private final String  name;
        private final boolean passed;
        private final String  detail;

        public CheckResult(String name, boolean passed, String detail) {
            this.name   = name;
            this.passed = passed;
            this.detail = detail;
        }

        public String  getName()   { return name; }
        public boolean isPassed()  { return passed; }
        public String  getDetail() { return detail; }
    }

    public static final class CertChainEntry {
        private final int               position;       // 0 = signer
        private final String            role;           // "Signer", "Intermediate CA", "Root CA"
        private final X509Certificate   certificate;
        private final String            revocationStatus;
        private final String            revocationMethod; // "OCSP", "CRL", "Skipped"

        public CertChainEntry(int position, String role,
                              X509Certificate certificate,
                              String revocationStatus,
                              String revocationMethod) {
            this.position         = position;
            this.role             = role;
            this.certificate      = certificate;
            this.revocationStatus = revocationStatus;
            this.revocationMethod = revocationMethod;
        }

        public int              getPosition()         { return position; }
        public String           getRole()             { return role; }
        public X509Certificate  getCertificate()      { return certificate; }
        public String           getRevocationStatus() { return revocationStatus; }
        public String           getRevocationMethod() { return revocationMethod; }
    }
}
