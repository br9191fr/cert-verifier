package com.cecurity.verifier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.util.Set;

/**
 * Loads trust anchors from a JKS/PKCS12 trust store or the JVM default cacerts.
 */
public final class TrustStoreLoader {

    private static final Logger log = LoggerFactory.getLogger(TrustStoreLoader.class);

    private TrustStoreLoader() {}

    public static Set<TrustAnchor> loadTrustAnchors(File trustStoreFile,
                                                     String password) throws Exception {
        KeyStore ks;

        if (trustStoreFile != null && trustStoreFile.exists()) {
            // Detect type by extension
            String name = trustStoreFile.getName().toLowerCase();
            String type = (name.endsWith(".p12") || name.endsWith(".pfx")) ? "PKCS12" : "JKS";
            ks = KeyStore.getInstance(type, "BC");
            try (FileInputStream fis = new FileInputStream(trustStoreFile)) {
                ks.load(fis, password == null ? null : password.toCharArray());
            }
            log.info("Trust store loaded: {} ({} entries)", trustStoreFile, ks.size());
        } else {
            // Use JVM default (JAVA_HOME/lib/security/cacerts)
            ks = KeyStore.getInstance("JKS");
            String javaHome  = System.getProperty("java.home");
            String cacertsPath = javaHome + "/lib/security/cacerts";
            try (FileInputStream fis = new FileInputStream(cacertsPath)) {
                ks.load(fis, "changeit".toCharArray());
            }
            log.info("Using JVM default cacerts ({} entries)", ks.size());
        }

        PKIXParameters params = new PKIXParameters(ks);
        return params.getTrustAnchors();
    }
}
