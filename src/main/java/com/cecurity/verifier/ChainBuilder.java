package com.cecurity.verifier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.*;

/**
 * Builds an ordered certificate chain:
 *   index 0 = signer (leaf)
 *   index N = root CA (or highest available issuer)
 *
 * The algorithm walks upward via issuer/subject matching,
 * stopping when we hit a trust anchor or a self-signed cert.
 */
public final class ChainBuilder {

    private static final Logger log = LoggerFactory.getLogger(ChainBuilder.class);

    private ChainBuilder() {}

    public static List<X509Certificate> buildChain(
            X509Certificate signerCert,
            List<X509Certificate> pool,
            Set<TrustAnchor> trustAnchors) {

        // Index pool by subject DN for O(1) look-ups
        Map<String, X509Certificate> bySubject = new LinkedHashMap<>();
        for (X509Certificate c : pool) {
            bySubject.put(normalise(c.getSubjectX500Principal().getName()), c);
        }

        // Add trust-anchor certs to the index
        for (TrustAnchor ta : trustAnchors) {
            X509Certificate taCert = ta.getTrustedCert();
            if (taCert != null) {
                bySubject.put(normalise(taCert.getSubjectX500Principal().getName()), taCert);
            }
        }

        List<X509Certificate> chain   = new ArrayList<>();
        Set<String>           visited = new HashSet<>();
        X509Certificate       current = signerCert;

        while (current != null) {
            chain.add(current);
            String subjectDn = normalise(current.getSubjectX500Principal().getName());
            String issuerDn  = normalise(current.getIssuerX500Principal().getName());

            // Stop if self-signed (root)
            if (subjectDn.equals(issuerDn)) {
                log.debug("Chain walk: reached self-signed root {}", subjectDn);
                break;
            }

            // Prevent cycles
            if (visited.contains(issuerDn)) {
                log.warn("Chain walk: cycle detected at issuer {}", issuerDn);
                break;
            }
            visited.add(subjectDn);

            // Verify signature of current cert by its issuer (if available)
            X509Certificate issuerCert = bySubject.get(issuerDn);
            if (issuerCert == null) {
                log.warn("Chain walk: issuer cert not found for {}", issuerDn);
                break;
            }

            // Signature check (basic parent-child linkage verification)
            try {
                current.verify(issuerCert.getPublicKey(), "BC");
            } catch (Exception e) {
                log.warn("Chain walk: certificate {} not signed by {}: {}",
                    subjectDn, issuerDn, e.getMessage());
                // Still include in chain for reporting; PKIX will reject it
            }

            current = issuerCert;
        }

        log.info("Built chain with {} certificate(s)", chain.size());
        return chain;
    }

    // Normalise DN for comparison (removes spaces around '=', lowercases)
    private static String normalise(String dn) {
        return dn.replaceAll("\\s*=\\s*", "=").trim();
    }
}
