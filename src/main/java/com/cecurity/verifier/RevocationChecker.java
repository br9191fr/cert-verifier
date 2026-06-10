package com.cecurity.verifier;

import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.X509ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.*;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.cert.*;
import java.util.*;

/**
 * Per-certificate revocation checker.
 *
 * Priority:
 *   1. OCSP (URL from Authority Information Access extension)
 *   2. CRL  (URL from CRL Distribution Points extension)
 *   3. Soft-fail if neither available (status = "Unknown – no endpoint")
 */
public final class RevocationChecker {

    private static final Logger log = LoggerFactory.getLogger(RevocationChecker.class);
    private static final int    TIMEOUT_MS = 8_000;

    private RevocationChecker() {}

    public static RevocationResult check(X509Certificate cert,
                                          List<X509Certificate> chain,
                                          int certIndex) {
        // The issuer is the next cert in the chain
        X509Certificate issuer = (certIndex + 1 < chain.size()) ? chain.get(certIndex + 1) : null;

        // 1. Try OCSP
        String ocspUrl = getOcspUrl(cert);
        if (ocspUrl != null && issuer != null) {
            try {
                RevocationResult r = checkOcsp(cert, issuer, ocspUrl);
                if (r != null) return r;
            } catch (Exception e) {
                log.warn("OCSP check failed for {}: {}", SignatureVerifier.subjectCN(cert), e.getMessage());
            }
        }

        // 2. Try CRL
        List<String> crlUrls = getCrlUrls(cert);
        for (String crlUrl : crlUrls) {
            try {
                RevocationResult r = checkCrl(cert, crlUrl);
                if (r != null) return r;
            } catch (Exception e) {
                log.warn("CRL check failed for {} at {}: {}",
                    SignatureVerifier.subjectCN(cert), crlUrl, e.getMessage());
            }
        }

        // 3. Soft-fail
        String reason = (ocspUrl == null && crlUrls.isEmpty())
            ? "No revocation endpoint found in certificate"
            : "All revocation endpoints unreachable";
        log.warn("{} – {}", reason, SignatureVerifier.subjectCN(cert));
        return new RevocationResult("Unknown", reason, "Soft-fail", true);
    }

    // ── OCSP ─────────────────────────────────────────────────────────────────

    private static RevocationResult checkOcsp(X509Certificate cert,
                                               X509Certificate issuer,
                                               String ocspUrl) throws Exception {

        DigestCalculatorProvider digCalcProv =
            new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();

        CertificateID certId = new CertificateID(
            digCalcProv.get(CertificateID.HASH_SHA1),
            new org.bouncycastle.cert.jcajce.JcaX509CertificateHolder(issuer),
            cert.getSerialNumber()
        );

        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(certId);
        // Add nonce to prevent replay
        BigInteger nonce = BigInteger.valueOf(System.currentTimeMillis());
        reqBuilder.setRequestExtensions(
            new org.bouncycastle.asn1.x509.Extensions(
                new org.bouncycastle.asn1.x509.Extension(
                    org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers.id_pkix_ocsp_nonce,
                    false,
                    new org.bouncycastle.asn1.DEROctetString(nonce.toByteArray())
                )
            )
        );
        OCSPReq req = reqBuilder.build();

        // POST to OCSP responder
        byte[] encoded = req.getEncoded();
        HttpURLConnection conn = (HttpURLConnection) new URL(ocspUrl).openConnection();
        conn.setConnectTimeout(TIMEOUT_MS);
        conn.setReadTimeout(TIMEOUT_MS);
        conn.setDoOutput(true);
        conn.setRequestMethod("POST");
        conn.setRequestProperty("Content-Type",   "application/ocsp-request");
        conn.setRequestProperty("Accept",         "application/ocsp-response");
        conn.setRequestProperty("Content-Length", String.valueOf(encoded.length));

        try (OutputStream out = conn.getOutputStream()) {
            out.write(encoded);
        }

        if (conn.getResponseCode() != 200) {
            throw new IOException("OCSP responder returned HTTP " + conn.getResponseCode());
        }

        byte[] responseBytes;
        try (InputStream in = conn.getInputStream()) {
            responseBytes = in.readAllBytes();
        }

        OCSPResp ocspResp = new OCSPResp(responseBytes);
        if (ocspResp.getStatus() != OCSPResp.SUCCESSFUL) {
            throw new IOException("OCSP response status: " + ocspResp.getStatus());
        }

        Object responseObject = ocspResp.getResponseObject();
        if (!(responseObject instanceof BasicOCSPResp)) {
            throw new IOException("OCSP response is not a BasicOCSPResponse (got: "
                + (responseObject == null ? "null" : responseObject.getClass().getName()) + ")");
        }
        BasicOCSPResp basicResp = (BasicOCSPResp) responseObject;
        SingleResp[] responses  = basicResp.getResponses();

        for (SingleResp sr : responses) {
            if (!sr.getCertID().matchesIssuer(
                    new org.bouncycastle.cert.jcajce.JcaX509CertificateHolder(issuer),
                    digCalcProv)) {
                continue;
            }
            if (!sr.getCertID().getSerialNumber().equals(cert.getSerialNumber())) {
                continue;
            }

            Object status = sr.getCertStatus();
            if (status == CertificateStatus.GOOD) {
                return new RevocationResult("GOOD", "Certificate is not revoked", "OCSP", true);
            } else if (status instanceof RevokedStatus) {
                RevokedStatus rs = (RevokedStatus) status;
                return new RevocationResult(
                    "REVOKED",
                    "Revoked on " + rs.getRevocationTime() +
                        (rs.hasRevocationReason() ? " reason=" + rs.getRevocationReason() : ""),
                    "OCSP", false);
            } else {
                return new RevocationResult("UNKNOWN", "OCSP status UNKNOWN", "OCSP", false);
            }
        }
        return null; // No matching response
    }

    // ── CRL ──────────────────────────────────────────────────────────────────

    private static RevocationResult checkCrl(X509Certificate cert, String crlUrl) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(crlUrl).openConnection();
        conn.setConnectTimeout(TIMEOUT_MS);
        conn.setReadTimeout(TIMEOUT_MS);
        conn.setRequestProperty("User-Agent", "SigVerifier/1.0");

        if (conn.getResponseCode() != 200) {
            throw new IOException("CRL endpoint returned HTTP " + conn.getResponseCode());
        }

        byte[] crlBytes;
        try (InputStream in = conn.getInputStream()) {
            crlBytes = in.readAllBytes();
        }

        CertificateFactory cf  = CertificateFactory.getInstance("X.509", "BC");
        X509CRL            crl = (X509CRL) cf.generateCRL(new ByteArrayInputStream(crlBytes));

        X509CRLEntry entry = crl.getRevokedCertificate(cert.getSerialNumber());
        if (entry == null) {
            return new RevocationResult("GOOD", "Not present in CRL (thisUpdate="
                + crl.getThisUpdate() + ")", "CRL", true);
        } else {
            return new RevocationResult(
                "REVOKED",
                "Revoked on " + entry.getRevocationDate() +
                    (entry.getRevocationReason() != null ? " reason=" + entry.getRevocationReason() : ""),
                "CRL", false);
        }
    }

    // ── Extension parsers ────────────────────────────────────────────────────

    static String getOcspUrl(X509Certificate cert) {
        byte[] aiaBytes = cert.getExtensionValue(Extension.authorityInfoAccess.getId());
        if (aiaBytes == null) return null;
        try {
            byte[] inner = org.bouncycastle.asn1.DEROctetString.getInstance(aiaBytes).getOctets();
            AuthorityInformationAccess aia =
                AuthorityInformationAccess.getInstance(inner);
            for (AccessDescription ad : aia.getAccessDescriptions()) {
                if (X509ObjectIdentifiers.id_ad_ocsp.equals(ad.getAccessMethod())) {
                    GeneralName gn = ad.getAccessLocation();
                    if (gn.getTagNo() == GeneralName.uniformResourceIdentifier) {
                        return gn.getName().toString();
                    }
                }
            }
        } catch (Exception e) {
            log.debug("Could not parse AIA extension: {}", e.getMessage());
        }
        return null;
    }

    static List<String> getCrlUrls(X509Certificate cert) {
        List<String> urls = new ArrayList<>();
        byte[] cdpBytes = cert.getExtensionValue(Extension.cRLDistributionPoints.getId());
        if (cdpBytes == null) return urls;
        try {
            byte[] inner = org.bouncycastle.asn1.DEROctetString.getInstance(cdpBytes).getOctets();
            CRLDistPoint cdp = CRLDistPoint.getInstance(inner);
            for (DistributionPoint dp : cdp.getDistributionPoints()) {
                DistributionPointName dpn = dp.getDistributionPoint();
                if (dpn != null && dpn.getType() == DistributionPointName.FULL_NAME) {
                    for (GeneralName gn : GeneralNames.getInstance(dpn.getName()).getNames()) {
                        if (gn.getTagNo() == GeneralName.uniformResourceIdentifier) {
                            urls.add(gn.getName().toString());
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.debug("Could not parse CDP extension: {}", e.getMessage());
        }
        return urls;
    }

    // ─────────────────────────────────────────────────────────────────────────

    public static final class RevocationResult {
        private final String  status;
        private final String  detail;
        private final String  method;
        private final boolean good;

        public RevocationResult(String status, String detail, String method, boolean good) {
            this.status = status;
            this.detail = detail;
            this.method = method;
            this.good   = good;
        }

        public String  getStatus() { return status; }
        public String  getDetail() { return detail; }
        public String  getMethod() { return method; }
        public boolean isGood()    { return good; }
    }
}
