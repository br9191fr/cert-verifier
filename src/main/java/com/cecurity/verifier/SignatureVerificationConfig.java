package com.cecurity.verifier;

import java.io.File;

/**
 * Immutable configuration for a verification run.
 */
public final class SignatureVerificationConfig {

    private final File   documentFile;
    private final File   signatureFile;
    private final File   trustStoreFile;
    private final String trustStorePassword;
    private final File   extraCertsFile;
    private final boolean revocationEnabled;
    private final boolean verbose;

    private SignatureVerificationConfig(Builder b) {
        this.documentFile       = b.documentFile;
        this.signatureFile      = b.signatureFile;
        this.trustStoreFile     = b.trustStoreFile;
        this.trustStorePassword = b.trustStorePassword;
        this.extraCertsFile     = b.extraCertsFile;
        this.revocationEnabled  = b.revocationEnabled;
        this.verbose            = b.verbose;
    }

    public File   getDocumentFile()       { return documentFile; }
    public File   getSignatureFile()      { return signatureFile; }
    public File   getTrustStoreFile()     { return trustStoreFile; }
    public String getTrustStorePassword() { return trustStorePassword; }
    public File   getExtraCertsFile()     { return extraCertsFile; }
    public boolean isRevocationEnabled()  { return revocationEnabled; }
    public boolean isVerbose()            { return verbose; }

    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private File   documentFile;
        private File   signatureFile;
        private File   trustStoreFile;
        private String trustStorePassword = "changeit";
        private File   extraCertsFile;
        private boolean revocationEnabled = true;
        private boolean verbose           = false;

        public Builder documentFile(File f)         { documentFile = f; return this; }
        public Builder signatureFile(File f)         { signatureFile = f; return this; }
        public Builder trustStoreFile(File f)        { trustStoreFile = f; return this; }
        public Builder trustStorePassword(String p)  { trustStorePassword = p; return this; }
        public Builder extraCertsFile(File f)        { extraCertsFile = f; return this; }
        public Builder revocationEnabled(boolean b)  { revocationEnabled = b; return this; }
        public Builder verbose(boolean b)            { verbose = b; return this; }

        public SignatureVerificationConfig build() { return new SignatureVerificationConfig(this); }
    }
}
