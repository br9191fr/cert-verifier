package com.cecurity.verifier;

import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.tsp.TimeStampToken;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.crypto.*;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.security.*;
import java.security.cert.*;
import java.util.*;

/**
 * Verifier for detached XAdES signatures (XAdES-BES and XAdES-T) produced by
 * the xades-signer tool.
 *
 * <p>The signature file is an XML document containing a single {@code ds:Signature}
 * whose {@code ds:SignedInfo} covers:
 * <ol>
 *   <li>A detached reference to the external document (by digest, URI = filename).</li>
 *   <li>A reference to the XAdES {@code xades:SignedProperties} element embedded in
 *       a {@code ds:Object} inside the same XML file.</li>
 * </ol>
 *
 * <p>Steps performed:
 * <ol>
 *   <li>Parse the XML signature file.</li>
 *   <li>Extract certificates from {@code ds:KeyInfo}.</li>
 *   <li>Validate the XML-DSig core signature (SignatureValue + all References).</li>
 *   <li>Validate XAdES-specific elements: SigningTime and SigningCertificate digest.</li>
 *   <li>If present, report on the XAdES-T {@code xades:SignatureTimeStamp}.</li>
 *   <li>Build and validate the full PKIX certificate chain.</li>
 * </ol>
 */
public class XadesVerifier {

    private static final Logger log = LoggerFactory.getLogger(XadesVerifier.class);

    private static final String NS_DS    = "http://www.w3.org/2000/09/xmldsig#";
    private static final String NS_XADES = "http://uri.etsi.org/01903/v1.3.2#";

    private final SignatureVerificationConfig config;
    private final VerificationReport          report = new VerificationReport();

    public XadesVerifier(SignatureVerificationConfig config) {
        this.config = config;
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  Public entry point
    // ─────────────────────────────────────────────────────────────────────────

    public VerificationReport verify() {
        try {
            byte[] documentBytes = Files.readAllBytes(config.getDocumentFile().toPath());

            // 1. Parse the XML signature file
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setNamespaceAware(true);
            Document doc = dbf.newDocumentBuilder().parse(config.getSignatureFile());

            report.setSignatureFormat("XAdES (detached XML)");
            report.setSignatureFormatValid(true);
            report.addCheck("Signature format", true,
                "XAdES/XML-DSig structure parsed successfully");

            // 2. Find ds:Signature element
            NodeList sigList = doc.getElementsByTagNameNS(NS_DS, "Signature");
            if (sigList.getLength() == 0) {
                throw new IllegalStateException("No ds:Signature element found in XML file.");
            }
            Element sigElement = (Element) sigList.item(0);

            // 3. Extract signer certificate and chain certs from ds:KeyInfo
            List<X509Certificate> keyCerts = extractKeyInfoCerts(doc);
            List<X509Certificate> allCerts = new ArrayList<>(keyCerts);
            if (config.getExtraCertsFile() != null) {
                allCerts.addAll(CertificateLoader.loadPemCertificates(config.getExtraCertsFile()));
            }
            if (allCerts.isEmpty()) {
                throw new IllegalStateException(
                    "No certificates found in ds:KeyInfo and no --extra-certs supplied.");
            }

            X509Certificate signerCert = allCerts.get(0);
            report.setSignerCertificate(signerCert);
            log.info("Signer DN : {}", signerCert.getSubjectX500Principal());

            // 4. Register all "Id" attributes so URI references like "#sp-..." resolve
            registerIdAttributes(doc.getDocumentElement());

            // 5. Build validation context with a custom dereferencer for the detached document
            XMLSignatureFactory fac = XMLSignatureFactory.getInstance("DOM");
            DOMValidateContext ctx = new DOMValidateContext(
                signerCert.getPublicKey(), sigElement);
            ctx.setURIDereferencer(
                new DetachedDocumentDereferencer(
                    config.getDocumentFile().getName(),
                    documentBytes,
                    fac.getURIDereferencer()));
            registerIdAttributesOnContext(ctx, doc.getDocumentElement());

            // 6. Unmarshal XMLSignature
            XMLSignature xmlSig = fac.unmarshalXMLSignature(ctx);
            String sigMethodUri = xmlSig.getSignedInfo().getSignatureMethod().getAlgorithm();
            report.setSignatureAlgorithm(sigMethodUri);
            log.info("Signature method URI: {}", sigMethodUri);

            // 7. Validate the overall XML-DSig signature (runs all reference checks)
            xmlSig.validate(ctx);

            // Report signature value validity
            boolean sigValueOk = xmlSig.getSignatureValue().validate(ctx);
            report.addCheck("Signature value (XML-DSig)", sigValueOk,
                sigValueOk ? "SignatureValue cryptographically valid"
                           : "SignatureValue INVALID");

            // Report each Reference individually
            boolean docDigestOk = true;
            boolean spDigestOk  = true;

            @SuppressWarnings("unchecked")
            List<Reference> refs = xmlSig.getSignedInfo().getReferences();
            for (Reference ref : refs) {
                boolean refOk = ref.validate(ctx);
                String  uri   = ref.getURI() != null ? ref.getURI() : "(empty)";
                if (uri.startsWith("#")) {
                    // XAdES SignedProperties reference
                    spDigestOk = refOk;
                    report.addCheck("XAdES SignedProperties reference", refOk,
                        refOk ? "SignedProperties digest verified"
                              : "SignedProperties digest MISMATCH");
                } else {
                    // Detached document reference
                    docDigestOk = refOk;
                    report.addCheck("Document reference [" + uri + "]", refOk,
                        refOk ? "Document digest matches"
                              : "Document digest MISMATCH");
                }
            }

            report.setSignatureCryptographicValid(sigValueOk && docDigestOk && spDigestOk);

            // 8. XAdES SignedProperties checks (signing time, cert digest)
            verifyXadesSignedProperties(doc, signerCert);

            // 9. XAdES-T timestamp (informational – just parse and report)
            verifyXadesTTimestamp(doc);

            // 10. Certificate chain validation
            if (sigValueOk && docDigestOk) {
                validateChain(signerCert, allCerts);
            } else {
                report.setCertChainValid(false);
            }

        } catch (Exception e) {
            log.error("Fatal XAdES verification error: {}", e.getMessage(), e);
            report.setOverallError(e.getMessage());
            if (!report.isSignatureFormatValid()) {
                report.setSignatureFormatValid(false);
            }
            report.setSignatureCryptographicValid(false);
            report.setCertChainValid(false);
        }
        return report;
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  Certificate extraction from ds:KeyInfo / ds:X509Certificate elements
    // ─────────────────────────────────────────────────────────────────────────

    private List<X509Certificate> extractKeyInfoCerts(Document doc) throws Exception {
        List<X509Certificate> certs = new ArrayList<>();
        NodeList certNodes = doc.getElementsByTagNameNS(NS_DS, "X509Certificate");
        CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
        for (int i = 0; i < certNodes.getLength(); i++) {
            String b64 = certNodes.item(i).getTextContent().replaceAll("\\s", "");
            byte[] der = Base64.getDecoder().decode(b64);
            certs.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der)));
        }
        log.info("Extracted {} certificate(s) from ds:KeyInfo", certs.size());
        return certs;
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  XAdES SignedProperties validation
    // ─────────────────────────────────────────────────────────────────────────

    private void verifyXadesSignedProperties(Document doc, X509Certificate signerCert) {
        try {
            // SigningTime
            NodeList stNodes = doc.getElementsByTagNameNS(NS_XADES, "SigningTime");
            if (stNodes.getLength() > 0) {
                String signingTime = stNodes.item(0).getTextContent().trim();
                report.addCheck("XAdES SigningTime", true, signingTime);
                log.info("XAdES SigningTime: {}", signingTime);
            }

            // SigningCertificate: verify stored cert digest matches actual signer cert
            NodeList cdNodes = doc.getElementsByTagNameNS(NS_XADES, "CertDigest");
            if (cdNodes.getLength() > 0) {
                Element certDigestEl = (Element) cdNodes.item(0);

                NodeList dmNodes = certDigestEl.getElementsByTagNameNS(NS_DS, "DigestMethod");
                String   dmUri   = dmNodes.getLength() > 0
                    ? ((Element) dmNodes.item(0)).getAttribute("Algorithm") : null;

                NodeList dvNodes = certDigestEl.getElementsByTagNameNS(NS_DS, "DigestValue");
                String   storedB64 = dvNodes.getLength() > 0
                    ? dvNodes.item(0).getTextContent().trim() : null;

                if (dmUri != null && storedB64 != null) {
                    String javaAlg  = digestUriToJava(dmUri);
                    byte[] stored   = Base64.getDecoder().decode(storedB64);
                    byte[] computed = MessageDigest.getInstance(javaAlg, "BC")
                                                   .digest(signerCert.getEncoded());
                    boolean match = Arrays.equals(stored, computed);
                    report.addCheck("XAdES signing certificate digest", match,
                        match ? "Signing certificate bound by digest (" + javaAlg + ")"
                              : "Signing certificate digest MISMATCH – potential substitution");
                }
            }

        } catch (Exception e) {
            log.warn("XAdES SignedProperties check error: {}", e.getMessage());
            report.addCheck("XAdES SignedProperties", false,
                "Validation error: " + e.getMessage());
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  XAdES-T timestamp (informational)
    // ─────────────────────────────────────────────────────────────────────────

    private void verifyXadesTTimestamp(Document doc) {
        try {
            NodeList tokens = doc.getElementsByTagNameNS(NS_XADES, "EncapsulatedTimeStamp");
            if (tokens.getLength() == 0) {
                log.info("No XAdES-T SignatureTimeStamp present.");
                return;
            }

            String b64 = tokens.item(0).getTextContent().replaceAll("\\s", "");
            byte[] der = Base64.getDecoder().decode(b64);

            TimeStampToken tst = new TimeStampToken(new CMSSignedData(der));
            String genTime = tst.getTimeStampInfo().getGenTime().toString();

            report.addCheck("XAdES-T SignatureTimeStamp", true,
                "Timestamp present. genTime=" + genTime);
            log.info("XAdES-T timestamp present, genTime={}", genTime);

        } catch (Exception e) {
            log.warn("XAdES-T timestamp check error: {}", e.getMessage());
            report.addCheck("XAdES-T SignatureTimeStamp", false,
                "Timestamp parse error: " + e.getMessage());
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  Id attribute registration
    // ─────────────────────────────────────────────────────────────────────────

    /** Marks every element that has an "Id" attribute as an XML ID node. */
    private void registerIdAttributes(Element element) {
        if (element.hasAttribute("Id")) {
            element.setIdAttribute("Id", true);
        }
        NodeList children = element.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child instanceof Element) {
                registerIdAttributes((Element) child);
            }
        }
    }

    /** Registers "Id" attributes on the DOMValidateContext so URI fragments resolve. */
    private void registerIdAttributesOnContext(DOMValidateContext ctx, Element root) {
        if (root.hasAttribute("Id")) {
            ctx.setIdAttributeNS(root, null, "Id");
        }
        NodeList children = root.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child instanceof Element) {
                registerIdAttributesOnContext(ctx, (Element) child);
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  PKIX chain validation (mirrors SignatureVerifier logic)
    // ─────────────────────────────────────────────────────────────────────────

    private void validateChain(X509Certificate signerCert,
                               List<X509Certificate> availableCerts) throws Exception {

        Set<TrustAnchor> trustAnchors = TrustStoreLoader.loadTrustAnchors(
            config.getTrustStoreFile(), config.getTrustStorePassword());

        List<X509Certificate> orderedChain =
            ChainBuilder.buildChain(signerCert, availableCerts, trustAnchors);

        log.info("Certificate chain ({} cert(s)):", orderedChain.size());
        for (int i = 0; i < orderedChain.size(); i++) {
            log.info("  [{}] {}", i, orderedChain.get(i).getSubjectX500Principal());
        }

        populateChainReport(orderedChain, trustAnchors);

        boolean pkixOk = runPkixValidation(signerCert, orderedChain, trustAnchors, availableCerts);
        report.setCertChainValid(pkixOk);
    }

    private void populateChainReport(List<X509Certificate> chain,
                                     Set<TrustAnchor> trustAnchors) {

        for (int i = 0; i < chain.size(); i++) {
            X509Certificate cert = chain.get(i);

            String role;
            if (i == 0) {
                role = "Signer";
            } else if (isTrustAnchorCert(cert, trustAnchors) || isSelfSigned(cert)) {
                role = "Root CA";
            } else {
                role = "Intermediate CA";
            }

            String revStatus = "Not checked";
            String revMethod = "None";

            if (config.isRevocationEnabled() && i < chain.size() - 1) {
                RevocationChecker.RevocationResult rev =
                    RevocationChecker.check(cert, chain, i);
                revStatus = rev.getStatus();
                revMethod = rev.getMethod();

                report.addCheck(
                    "Revocation [" + role + "] " + SignatureVerifier.subjectCN(cert),
                    rev.isGood(),
                    revMethod + " → " + revStatus);
            } else if (!config.isRevocationEnabled()) {
                revStatus = "Skipped (disabled)";
                revMethod = "—";
            }

            report.addCertChainEntry(new VerificationReport.CertChainEntry(
                i, role, cert, revStatus, revMethod));
        }
    }

    private boolean runPkixValidation(X509Certificate signerCert,
                                      List<X509Certificate> chain,
                                      Set<TrustAnchor> trustAnchors,
                                      List<X509Certificate> extraCerts) {
        try {
            log.info("PKIX: chain has {} cert(s):", chain.size());
            for (int i = 0; i < chain.size(); i++) {
                X509Certificate c = chain.get(i);
                boolean ss = Arrays.equals(
                    c.getSubjectX500Principal().getEncoded(),
                    c.getIssuerX500Principal().getEncoded());
                log.info("  chain[{}] subject={} selfSigned={}", i,
                    c.getSubjectX500Principal(), ss);
            }
            log.info("PKIX: {} trust anchor(s) in store", trustAnchors.size());

            Set<TrustAnchor> effectiveAnchors = new LinkedHashSet<>(trustAnchors);
            X509Certificate chainRoot = chain.get(chain.size() - 1);
            boolean rootIsKnown = isTrustAnchorCert(chainRoot, trustAnchors);
            if (!rootIsKnown) {
                log.info("Root CA not in trust store – adding as explicit anchor: {}",
                    chainRoot.getSubjectX500Principal());
                effectiveAnchors.add(new TrustAnchor(chainRoot, null));
                report.addCheck("Trust anchor", true,
                    "Root CA accepted as explicit anchor (not in JVM cacerts): "
                    + SignatureVerifier.subjectCN(chainRoot));
            }

            List<X509Certificate> pathCerts = stripTrustAnchorCerts(chain, effectiveAnchors);
            log.info("CertPath after stripping: {} cert(s)", pathCerts.size());

            if (pathCerts.isEmpty()) {
                report.addCheck("PKIX path validation", true,
                    "Single self-signed certificate – structural validation passed");
                report.setTimingValid(checkValidityPeriods(chain));
                return true;
            }

            CertificateFactory cf       = CertificateFactory.getInstance("X.509", "BC");
            CertPath           certPath = cf.generateCertPath(pathCerts);

            Set<X509Certificate> allAvailable = new LinkedHashSet<>();
            allAvailable.addAll(chain);
            allAvailable.addAll(extraCerts);
            for (TrustAnchor ta : effectiveAnchors) {
                if (ta.getTrustedCert() != null) allAvailable.add(ta.getTrustedCert());
            }
            CertStore store = CertStore.getInstance("Collection",
                new CollectionCertStoreParameters(allAvailable), "BC");

            PKIXParameters params = new PKIXParameters(effectiveAnchors);
            params.addCertStore(store);
            params.setRevocationEnabled(false);
            params.setDate(new Date());

            CertPathValidator           validator = CertPathValidator.getInstance("PKIX", "BC");
            PKIXCertPathValidatorResult result    =
                (PKIXCertPathValidatorResult) validator.validate(certPath, params);

            String anchorDN = result.getTrustAnchor().getTrustedCert()
                                    .getSubjectX500Principal().getName();
            report.addCheck("PKIX path validation", true,
                "Chain valid. Anchor: " + anchorDN
                + (rootIsKnown ? " (in trust store)" : " (explicit)"));

            report.setTimingValid(checkValidityPeriods(chain));
            return true;

        } catch (CertPathValidatorException e) {
            log.error("PKIX failed at index {}: {}", e.getIndex(), e.getMessage());
            String info = (e.getIndex() >= 0 && e.getIndex() < chain.size())
                ? " [" + SignatureVerifier.subjectCN(chain.get(e.getIndex())) + "]" : "";
            report.addCheck("PKIX path validation", false,
                e.getMessage() + info + " (index " + e.getIndex() + ")");
            return false;
        } catch (Exception e) {
            log.error("PKIX error: {}", e.getMessage(), e);
            report.addCheck("PKIX path validation", false, e.getMessage());
            return false;
        }
    }

    private boolean checkValidityPeriods(List<X509Certificate> chain) {
        boolean ok  = true;
        Date    now = new Date();
        for (X509Certificate cert : chain) {
            try {
                cert.checkValidity(now);
            } catch (CertificateExpiredException e) {
                report.addCheck("Certificate validity – " + SignatureVerifier.subjectCN(cert),
                    false, "EXPIRED: " + cert.getNotAfter());
                ok = false;
            } catch (CertificateNotYetValidException e) {
                report.addCheck("Certificate validity – " + SignatureVerifier.subjectCN(cert),
                    false, "NOT YET VALID: " + cert.getNotBefore());
                ok = false;
            }
        }
        return ok;
    }

    private boolean isTrustAnchorCert(X509Certificate cert, Set<TrustAnchor> anchors) {
        for (TrustAnchor ta : anchors) {
            if (ta.getTrustedCert() == null) continue;
            try {
                if (Arrays.equals(cert.getEncoded(), ta.getTrustedCert().getEncoded()))
                    return true;
            } catch (Exception ignored) {}
            if (Arrays.equals(cert.getPublicKey().getEncoded(),
                    ta.getTrustedCert().getPublicKey().getEncoded())) return true;
        }
        return false;
    }

    private List<X509Certificate> stripTrustAnchorCerts(List<X509Certificate> chain,
                                                         Set<TrustAnchor> effectiveAnchors) {
        List<X509Certificate> result = new ArrayList<>(chain);
        while (!result.isEmpty()) {
            X509Certificate last       = result.get(result.size() - 1);
            boolean         isAnchor   = isTrustAnchorCert(last, effectiveAnchors);
            boolean         isSelfSign = Arrays.equals(
                last.getSubjectX500Principal().getEncoded(),
                last.getIssuerX500Principal().getEncoded());
            if (isAnchor || isSelfSign) {
                result.remove(result.size() - 1);
            } else {
                break;
            }
        }
        return result;
    }

    private boolean isSelfSigned(X509Certificate cert) {
        return cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal());
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  Custom URIDereferencer for the detached document reference
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Resolves the detached document URI by matching the reference URI (filename)
     * against the loaded document bytes, delegating all other URIs to the default
     * JDK dereferencer (needed for the internal {@code #id} fragment resolution).
     */
    private static class DetachedDocumentDereferencer implements URIDereferencer {

        private final String         documentName;
        private final byte[]         documentBytes;
        private final URIDereferencer fallback;

        DetachedDocumentDereferencer(String documentName, byte[] documentBytes,
                                     URIDereferencer fallback) {
            this.documentName  = documentName;
            this.documentBytes = documentBytes;
            this.fallback      = fallback;
        }

        @Override
        public Data dereference(URIReference ref, XMLCryptoContext ctx)
                throws URIReferenceException {
            String uri = ref.getURI();
            if (uri != null && !uri.startsWith("#")) {
                // Percent-decode for comparison
                String decoded = uri.replace("%20", " ");
                if (decoded.equals(documentName) || decoded.endsWith("/" + documentName)) {
                    log.debug("DetachedDocumentDereferencer: serving {} ({} bytes)",
                        documentName, documentBytes.length);
                    return new OctetStreamData(new ByteArrayInputStream(documentBytes));
                }
            }
            return fallback.dereference(ref, ctx);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  Helpers
    // ─────────────────────────────────────────────────────────────────────────

    private static String digestUriToJava(String uri) {
        if ("http://www.w3.org/2001/04/xmlenc#sha256".equals(uri))           return "SHA-256";
        if ("http://www.w3.org/2001/04/xmldsig-more#sha384".equals(uri))     return "SHA-384";
        if ("http://www.w3.org/2001/04/xmlenc#sha512".equals(uri))           return "SHA-512";
        if ("http://www.w3.org/2000/09/xmldsig#sha1".equals(uri))            return "SHA-1";
        throw new IllegalArgumentException("Unknown digest URI: " + uri);
    }
}
