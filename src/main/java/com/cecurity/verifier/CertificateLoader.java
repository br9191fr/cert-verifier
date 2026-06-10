package com.cecurity.verifier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.file.Files;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Loads one or more X.509 certificates from a PEM or DER file.
 */
public final class CertificateLoader {

    private static final Logger log = LoggerFactory.getLogger(CertificateLoader.class);

    private CertificateLoader() {}

    /**
     * Loads all certificates found in a PEM file (may contain multiple blocks).
     * Falls back to DER if no PEM header is found.
     */
    public static List<X509Certificate> loadPemCertificates(File file) throws Exception {
        List<X509Certificate>  result  = new ArrayList<>();
        CertificateFactory     cf      = CertificateFactory.getInstance("X.509", "BC");
        byte[]                 raw     = Files.readAllBytes(file.toPath());
        String                 content = new String(raw);

        if (content.contains("-----BEGIN CERTIFICATE-----")) {
            // Split on multiple PEM blocks
            String[] blocks = content.split("(?=-----BEGIN CERTIFICATE-----)");
            for (String block : blocks) {
                block = block.trim();
                if (block.isEmpty()) continue;
                try {
                    String b64 = block
                        .replaceAll("-----BEGIN CERTIFICATE-----", "")
                        .replaceAll("-----END CERTIFICATE-----",   "")
                        .replaceAll("\\s", "");
                    byte[] der = Base64.getDecoder().decode(b64);
                    X509Certificate cert = (X509Certificate)
                        cf.generateCertificate(new ByteArrayInputStream(der));
                    result.add(cert);
                    log.debug("Loaded cert: {}", cert.getSubjectX500Principal());
                } catch (Exception e) {
                    log.warn("Skipping invalid cert block: {}", e.getMessage());
                }
            }
        } else {
            // Try DER
            X509Certificate cert = (X509Certificate)
                cf.generateCertificate(new ByteArrayInputStream(raw));
            result.add(cert);
            log.debug("Loaded DER cert: {}", cert.getSubjectX500Principal());
        }

        log.info("Loaded {} certificate(s) from {}", result.size(), file.getName());
        return result;
    }
}
