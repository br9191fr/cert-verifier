package com.cecurity.verifier;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.File;
import java.security.Security;
import java.util.concurrent.Callable;

/**
 * Entry point – detached signature verifier.
 *
 * Usage:
 *   java -jar sig-verifier.jar \
 *        --document document.pdf \
 *        --signature document.pdf.p7s \
 *        [--truststore ca-bundle.jks] \
 *        [--truststore-password changeit] \
 *        [--no-revocation] \
 *        [--extra-certs intermediate.pem]
 */
@Command(
    name        = "sig-verifier",
    mixinStandardHelpOptions = true,
    version     = "1.0.0",
    description = "Full cryptographic verification of a detached CMS/PKCS#7 signature " +
                  "with complete certificate chain validation (PKIX, OCSP, CRL)."
)
public class Main implements Callable<Integer> {

    private static final Logger log = LoggerFactory.getLogger(Main.class);

    @Option(names = {"-d", "--document"}, required = true,
            description = "Path to the signed document (original data).")
    private File documentFile;

    @Option(names = {"-s", "--signature"}, required = true,
            description = "Path to the detached signature file (.p7s / .sig / DER or PEM).")
    private File signatureFile;

    @Option(names = {"-t", "--truststore"},
            description = "JKS/PKCS12 trust-store containing trusted root CAs. " +
                          "If omitted the JVM default cacerts is used.")
    private File trustStore;

    @Option(names = {"-p", "--truststore-password"}, defaultValue = "changeit",
            description = "Password for the trust-store (default: changeit).")
    private String trustStorePassword;

    @Option(names = {"--extra-certs"},
            description = "PEM file with extra intermediate certificates to add to the " +
                          "validation path (useful when they are not embedded in the signature).")
    private File extraCerts;

    @Option(names = {"--no-revocation"},
            description = "Disable OCSP/CRL revocation checking (useful for offline testing).")
    private boolean noRevocation;

    @Option(names = {"--verbose", "-v"},
            description = "Print full certificate details for each chain element.")
    private boolean verbose;

    // -------------------------------------------------------------------------

    public static void main(String[] args) {
        // Register Bouncy Castle as highest-priority JCE provider
        Security.insertProviderAt(new BouncyCastleProvider(), 1);

        int exit = new CommandLine(new Main()).execute(args);
        System.exit(exit);
    }

    @Override
    public Integer call() {
        log.info("=== Detached Signature Verifier v1.0 ===");

        SignatureVerificationConfig config = SignatureVerificationConfig.builder()
            .documentFile(documentFile)
            .signatureFile(signatureFile)
            .trustStoreFile(trustStore)
            .trustStorePassword(trustStorePassword)
            .extraCertsFile(extraCerts)
            .revocationEnabled(!noRevocation)
            .verbose(verbose)
            .build();

        SignatureVerifier verifier = new SignatureVerifier(config);
        VerificationReport report  = verifier.verify();

        ReportPrinter.print(report);

        return report.isOverallValid() ? 0 : 1;
    }
}
