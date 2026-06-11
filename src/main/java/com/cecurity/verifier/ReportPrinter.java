package com.cecurity.verifier;

import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.List;

/**
 * Prints a human-readable verification report to stdout.
 * Uses ANSI colour codes for terminal output (gracefully degrades without a TTY).
 */
public final class ReportPrinter {

    // ANSI codes
    private static final String RESET  = "\u001B[0m";
    private static final String BOLD   = "\u001B[1m";
    private static final String GREEN  = "\u001B[32m";
    private static final String RED    = "\u001B[31m";
    private static final String YELLOW = "\u001B[33m";
    private static final String CYAN   = "\u001B[36m";
    private static final String WHITE  = "\u001B[97m";
    private static final String DIM    = "\u001B[2m";

    private static final SimpleDateFormat SDF =
        new SimpleDateFormat("yyyy-MM-dd HH:mm:ss z");

    private ReportPrinter() {}

    public static void print(VerificationReport r) {
        System.out.println();
        sep('═', 72, BOLD + CYAN);
        System.out.println(BOLD + CYAN +
            "  DÉTAILED SIGNATURE VERIFICATION REPORT" + RESET);
        sep('═', 72, BOLD + CYAN);

        // ── Files & format ────────────────────────────────────────────────────
        section("SIGNATURE METADATA");
        kv("Format",            r.getSignatureFormat());
        kv("Signature algorithm", oidFriendly(r.getSignatureAlgorithm()));
        kv("Digest algorithm",    oidFriendly(r.getDigestAlgorithm()));

        // ── Signer certificate ────────────────────────────────────────────────
        if (r.getSignerCertificate() != null) {
            section("SIGNER CERTIFICATE");
            printCertSummary(r.getSignerCertificate(), 0);
        }

        // ── Verification checks ───────────────────────────────────────────────
        section("CRYPTOGRAPHIC CHECKS");
        for (VerificationReport.CheckResult c : r.getChecks()) {
            String icon  = c.isPassed() ? GREEN + "✔" + RESET : RED + "✘" + RESET;
            String label = c.isPassed() ? GREEN : RED;
            System.out.printf("  %s  %-46s %s%s%s%n",
                icon,
                label + c.getName() + RESET,
                DIM, c.getDetail(), RESET);
        }

        // ── Certificate chain ─────────────────────────────────────────────────
        List<VerificationReport.CertChainEntry> chain = r.getCertChain();
        if (!chain.isEmpty()) {
            section("CERTIFICATE CHAIN (" + chain.size() + " certificate(s))");
            for (VerificationReport.CertChainEntry entry : chain) {
                System.out.println();
                String roleColor = roleColor(entry.getRole());
                System.out.printf("  %s[%d] %s%s%n",
                    roleColor, entry.getPosition(), entry.getRole(), RESET);
                printCertSummary(entry.getCertificate(), 4);
                System.out.printf("    %s%-20s%s %s%n",
                    BOLD, "Revocation :", RESET,
                    revocationColor(entry.getRevocationStatus()) +
                        entry.getRevocationStatus() +
                        DIM + " (" + entry.getRevocationMethod() + ")" + RESET);

                // Show chain connector arrow
                if (entry.getPosition() < chain.size() - 1) {
                    System.out.println(DIM + "         ↑  issued by" + RESET);
                }
            }
        }

        // ── Overall verdict ───────────────────────────────────────────────────
        System.out.println();
        sep('─', 72, DIM);
        boolean ok = r.isOverallValid();
        String verdict = ok
            ? GREEN + BOLD + "  ✔  SIGNATURE VALID — All checks passed" + RESET
            : RED   + BOLD + "  ✘  SIGNATURE INVALID — One or more checks failed" + RESET;
        System.out.println(verdict);
        if (!ok && r.getOverallError() != null) {
            System.out.println(RED + "     Error: " + r.getOverallError() + RESET);
        }
        sep('═', 72, BOLD + CYAN);
        System.out.println();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static void printCertSummary(X509Certificate cert, int indent) {
        String pad = " ".repeat(indent);
        kv(pad + "Subject",      cert.getSubjectX500Principal().getName());
        kv(pad + "Issuer",       cert.getIssuerX500Principal().getName());
        kv(pad + "Serial",       cert.getSerialNumber().toString(16).toUpperCase());
        kv(pad + "Valid from",   SDF.format(cert.getNotBefore()));
        kv(pad + "Valid until",  SDF.format(cert.getNotAfter()));
        kv(pad + "Key algorithm", cert.getPublicKey().getAlgorithm() +
            " " + keySizeBits(cert) + " bits");
        kv(pad + "Sig algorithm", cert.getSigAlgName());

        // Key usages
        boolean[] ku = cert.getKeyUsage();
        if (ku != null) {
            StringBuilder sb = new StringBuilder();
            String[] names = {"digitalSignature","nonRepudiation","keyEncipherment",
                              "dataEncipherment","keyAgreement","keyCertSign","cRLSign",
                              "encipherOnly","decipherOnly"};
            for (int i = 0; i < ku.length && i < names.length; i++) {
                if (ku[i]) { if (sb.length() > 0) sb.append(", "); sb.append(names[i]); }
            }
            if (sb.length() > 0) kv(pad + "Key usage", sb.toString());
        }

        // OCSP / CRL URLs
        String ocsp = RevocationChecker.getOcspUrl(cert);
        if (ocsp != null) kv(pad + "OCSP", ocsp);
        List<String> crls = RevocationChecker.getCrlUrls(cert);
        if (!crls.isEmpty()) kv(pad + "CRL DP", crls.get(0));
    }

    private static void section(String title) {
        System.out.println();
        System.out.println(BOLD + WHITE + "  ▶ " + title + RESET);
        System.out.println(DIM + "  " + "─".repeat(68) + RESET);
    }

    private static void sep(char c, int n, String color) {
        System.out.println(color + String.valueOf(c).repeat(n) + RESET);
    }

    private static void kv(String key, String value) {
        if (value == null || value.isBlank()) return;
        System.out.printf("    %-22s %s%n", key + ":", value);
    }

    private static String roleColor(String role) {
        return BOLD + GREEN;
        /*
        return switch (role) {
            case "Root CA"         -> BOLD + YELLOW;
            case "Intermediate CA" -> BOLD + CYAN;
            default                -> BOLD + GREEN;
        };
         */
    }

    private static String revocationColor(String status) {
        if (status == null) return DIM;
        return YELLOW;
        /*
        return switch (status.toUpperCase()) {
            case "GOOD"    -> GREEN;
            case "REVOKED" -> RED + BOLD;
            default        -> YELLOW;
        };
         */
    }

    private static int keySizeBits(X509Certificate cert) {
        try {
            java.security.PublicKey pk = cert.getPublicKey();
            if (pk instanceof java.security.interfaces.RSAPublicKey) {
                return ((java.security.interfaces.RSAPublicKey) pk).getModulus().bitLength();
            }
            if (pk instanceof java.security.interfaces.ECPublicKey) {
                return ((java.security.interfaces.ECPublicKey) pk)
                    .getParams().getOrder().bitLength();
            }
        } catch (Exception ignored) {}
        return 0;
    }

    private static String oidFriendly(String oidOrName) {
        if (oidOrName == null) return "(unknown)";
        return oidOrName;
        /*
        return switch (oidOrName) {
            case "1.2.840.113549.1.1.11" -> "SHA256withRSA";
            case "1.2.840.113549.1.1.12" -> "SHA384withRSA";
            case "1.2.840.113549.1.1.13" -> "SHA512withRSA";
            case "1.2.840.10045.4.3.2"   -> "SHA256withECDSA";
            case "1.2.840.10045.4.3.3"   -> "SHA384withECDSA";
            case "1.2.840.10045.4.3.4"   -> "SHA512withECDSA";
            case "2.16.840.1.101.3.4.2.1" -> "SHA-256";
            case "2.16.840.1.101.3.4.2.2" -> "SHA-384";
            case "2.16.840.1.101.3.4.2.3" -> "SHA-512";
            default -> oidOrName;
        };
         */
    }
}
