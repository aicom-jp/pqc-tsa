// Bouncy Castle（Java）との相互運用の確認。scripts/interop-bc.sh から使う。
//
// Java 17 以降の単一ファイル起動で動かす（java -cp <BC の jar> BcInterop.java <コマンド> ...）。
//
//   vectors    <tsv>                                   RFC 10073 付録E の証明書と署名を BC で検証する
//   verify-tsr <tsr> <tsq> <root.pem> <inter.pem|->    タイムスタンプの応答を BC で検証する（署名、要求との対応、
//                                                       証明書チェーン、EKU）。改ざんしたもの、digestAlgorithm・
//                                                       signatureAlgorithm を差し替えたものが拒否されることも確かめる
//   query      <ポリシー OID> <データ> <tsq>             BC で要求を作る（SHA-512、nonce、certReq）
//   make-tsa   <alg> <ca.key> <ca.pem> <出力の接頭辞>   BC で鍵（コンポジット、ML-DSA、SLH-DSA）を作り、試験用の CA で TSA 証明書を
//                                                       発行する（<接頭辞>.p8・.der）
//   stamp      <接頭辞> <alg> <tsq> <tsr> <ca.pem|->    BC を TSA にして、その鍵でタイムスタンプを発行する
//
// 試験用（本番には使わない）。BC の版は scripts/interop-bc.sh が決める。
import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.*;

import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.*;
import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.tsp.*;
import org.bouncycastle.util.Store;
import org.bouncycastle.util.io.pem.PemReader;

public class BcInterop {
    static int fails = 0;

    static void check(String label, boolean ok) {
        System.out.println("    [" + (ok ? "PASS" : "FAIL") + "] " + label);
        if (!ok) fails++;
    }

    static byte[] pem(String path) throws IOException {
        try (PemReader r = new PemReader(new FileReader(path))) {
            return r.readPemObject().getContent();
        }
    }

    static X509Certificate cert(byte[] der) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509", "BC")
                .generateCertificate(new ByteArrayInputStream(der));
    }

    static X509Certificate certFile(String path) throws Exception {
        byte[] b = Files.readAllBytes(Path.of(path));
        return cert(new String(b, 0, Math.min(b.length, 11)).startsWith("-----BEGIN") ? pem(path) : b);
    }

    static PrivateKey privateKey(byte[] pkcs8) throws Exception {
        PrivateKeyInfo info = PrivateKeyInfo.getInstance(pkcs8);
        String oid = info.getPrivateKeyAlgorithm().getAlgorithm().getId();
        return KeyFactory.getInstance(oid, "BC").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    }

    // ---------------------------------------------------------------- vectors
    static void vectors(String tsv) throws Exception {
        List<String> lines = Files.readAllLines(Path.of(tsv));
        Base64.Decoder b64 = Base64.getDecoder();
        byte[] m = b64.decode(lines.get(0));
        byte[] ctx = b64.decode(lines.get(1));
        int n = 0;
        for (String line : lines.subList(2, lines.size())) {
            String[] f = line.split("\t");
            if (!f[0].startsWith("id-MLDSA")) continue;
            String name = f[0].substring(3);
            n++;
            X509Certificate c = cert(b64.decode(f[1]));
            String oid = c.getSigAlgOID();
            boolean certOk;
            try {
                c.verify(c.getPublicKey(), "BC");
                certOk = true;
            } catch (Exception e) {
                certOk = false;
            }
            Signature s = Signature.getInstance(name, "BC");
            s.initVerify(c.getPublicKey());
            s.update(m);
            boolean sigOk = s.verify(b64.decode(f[3]));
            Signature s2 = Signature.getInstance(name, "BC");
            s2.setParameter(new ContextParameterSpec(ctx));
            s2.initVerify(c.getPublicKey());
            s2.update(m);
            boolean ctxOk = s2.verify(b64.decode(f[4]));
            // 公開鍵の符号化が付録E の pk と同じ（RFC 10073 4 章の連結）
            byte[] pk = SubjectPublicKeyInfo.getInstance(c.getPublicKey().getEncoded()).getPublicKeyData().getBytes();
            boolean pkOk = Arrays.equals(pk, b64.decode(f[2]));
            check(name + " (" + oid + "): 自己署名証明書 " + certOk + "、署名 " + sigOk + "、ctx 付きの署名 " + ctxOk
                    + "、公開鍵の符号化 " + pkOk, certOk && sigOk && ctxOk && pkOk);
        }
        System.out.println("  付録E のコンポジット " + n + " 種");
    }

    // ------------------------------------------------------------- verify-tsr
    static void verifyTsr(String tsrPath, String tsqPath, String rootPem, String interPem) throws Exception {
        byte[] tsr = Files.readAllBytes(Path.of(tsrPath));
        TimeStampRequest req = new TimeStampRequest(Files.readAllBytes(Path.of(tsqPath)));
        TimeStampResponse resp = new TimeStampResponse(tsr);
        System.out.println("  " + tsrPath + "（" + tsr.length + " バイト）");
        resp.validate(req); // 状態、nonce、messageImprint、ポリシー、certReq（RFC 3161 §2.4.2）
        check("応答が要求と対応する（TimeStampResponse.validate）", true);
        TimeStampToken tok = resp.getTimeStampToken();
        SignerInformation si = tok.toCMSSignedData().getSignerInfos().getSigners().iterator().next();
        String sigOid = si.getEncryptionAlgOID();
        String name = new DefaultAlgorithmNameFinder().getAlgorithmName(new ASN1ObjectIdentifier(sigOid));
        System.out.println("    signatureAlgorithm " + sigOid + "（" + name + "）、digestAlgorithm " + si.getDigestAlgOID());

        Store<X509CertificateHolder> certs = tok.getCertificates();
        Collection<X509CertificateHolder> match = certs.getMatches(tok.getSID());
        check("署名者の証明書がトークンにある", match.size() == 1);
        X509CertificateHolder holder = match.iterator().next();
        tok.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(holder));
        check("トークンの署名を検証できる（TimeStampToken.validate：ESSCertIDv2 の照合を含む）", true);
        org.bouncycastle.asn1.cms.Attribute cap = si.getSignedAttributes().get(CMSAttributes.cmsAlgorithmProtect);
        check("CMSAlgorithmProtection がある", cap != null);

        // 証明書チェーン（PKIX）と EKU
        X509Certificate tsa = new JcaX509CertificateConverter().setProvider("BC").getCertificate(holder);
        List<X509Certificate> chain = new ArrayList<>(List.of(tsa));
        if (!interPem.equals("-")) chain.add(certFile(interPem));
        CertPath path = CertificateFactory.getInstance("X.509", "BC").generateCertPath(chain);
        PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(certFile(rootPem), null)));
        params.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX", "BC").validate(path, params);
        check("証明書チェーンを検証できる（PKIX、ルートまで）", true);
        check("EKU が timeStamping だけでクリティカル",
                tsa.getExtendedKeyUsage().equals(List.of("1.3.6.1.5.5.7.3.8"))
                        && tsa.getCriticalExtensionOIDs().contains("2.5.29.37"));

        // 負の試験：署名値の 1 ビットを変える、ML-DSA 部だけ・古典成分だけにする
        byte[] sig = si.getSignature();
        for (String kind : new String[] {"末尾の 1 ビット", "先頭の 1 ビット"}) {
            byte[] bad = sig.clone();
            int pos = kind.startsWith("末尾") ? bad.length - 1 : 10;
            bad[pos] ^= 1;
            check("拒否：署名の" + kind + "を変える", !validates(replaceSignature(tok, si, bad), holder));
        }
        // 負の試験：SignerInfo の digestAlgorithm・signatureAlgorithm だけを差し替える（署名属性はそのまま）。
        // CMSAlgorithmProtection の照合か、署名の検証のどちらかで拒否されるはず。どちらで拒否されたかを記録する
        ASN1ObjectIdentifier sha512 = org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha512;
        ASN1ObjectIdentifier otherDigest = si.getDigestAlgOID().equals(sha512.getId())
                ? org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha384 : sha512;
        ASN1ObjectIdentifier mldsa87 = org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_ml_dsa_87;
        ASN1ObjectIdentifier otherSig = sigOid.equals(mldsa87.getId())
                ? org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_ml_dsa_65 : mldsa87;
        for (boolean digest : new boolean[] {true, false}) {
            TimeStampToken bad = replaceAlgorithm(tok, digest ? otherDigest : null, digest ? null : otherSig);
            String why = whyRejected(bad, holder);
            check("拒否：SignerInfo の " + (digest ? "digestAlgorithm を " + otherDigest : "signatureAlgorithm を " + otherSig)
                    + " に差し替える（" + why + "）", why != null);
        }
    }

    /** SignerInfo の digestAlgorithm か signatureAlgorithm だけを差し替えたトークンを作る */
    static TimeStampToken replaceAlgorithm(TimeStampToken tok, ASN1ObjectIdentifier digest, ASN1ObjectIdentifier sig)
            throws Exception {
        ContentInfo ci = tok.toCMSSignedData().toASN1Structure();
        SignedData sd = SignedData.getInstance(ci.getContent());
        SignerInfo s = SignerInfo.getInstance(sd.getSignerInfos().getObjectAt(0));
        SignerInfo bad = new SignerInfo(s.getSID(),
                digest != null ? new AlgorithmIdentifier(digest) : s.getDigestAlgorithm(),
                s.getAuthenticatedAttributes(),
                sig != null ? new AlgorithmIdentifier(sig) : s.getDigestEncryptionAlgorithm(),
                s.getEncryptedDigest(), s.getUnauthenticatedAttributes());
        ASN1EncodableVector algs = new ASN1EncodableVector();
        for (ASN1Encodable a : sd.getDigestAlgorithms()) algs.add(a);
        if (digest != null) algs.add(new AlgorithmIdentifier(digest));
        SignedData sd2 = new SignedData(new DERSet(algs), sd.getEncapContentInfo(), sd.getCertificates(), sd.getCRLs(),
                new DERSet(bad));
        return new TimeStampToken(new CMSSignedData(new ContentInfo(CMSObjectIdentifiers.signedData, sd2)));
    }

    /** 拒否されたらその理由（例外のメッセージ）、受理されたら null */
    static String whyRejected(TimeStampToken tok, X509CertificateHolder holder) {
        try {
            tok.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(holder));
            return null;
        } catch (Exception e) {
            Throwable t = e;
            while (t.getCause() != null && t.getCause() != t) t = t.getCause();
            return e.getClass().getSimpleName() + ": " + e.getMessage()
                    + (t != e ? " / " + t.getClass().getSimpleName() + ": " + t.getMessage() : "");
        }
    }

    // ------------------------------------------------------------------ query
    static void query(String policy, String data, String out) throws Exception {
        TimeStampRequestGenerator g = new TimeStampRequestGenerator();
        g.setCertReq(true);
        g.setReqPolicy(new ASN1ObjectIdentifier(policy));
        byte[] imprint = MessageDigest.getInstance("SHA-512").digest(Files.readAllBytes(Path.of(data)));
        TimeStampRequest req = g.generate(TSPAlgorithms.SHA512, imprint, new BigInteger(64, new SecureRandom()));
        Files.write(Path.of(out), req.getEncoded());
        System.out.println("  BC で要求を作りました：" + out + "（" + req.getEncoded().length + " バイト、ポリシー " + policy + "）");
    }

    /** 署名値の位置を符号化から探して、差し替えたトークンを作る（ほかは同じバイト列） */
    static TimeStampToken replaceSignature(TimeStampToken tok, SignerInformation si, byte[] sig) throws Exception {
        byte[] enc = tok.getEncoded();
        byte[] orig = si.getSignature();
        int at = -1;
        for (int i = 0; i + orig.length <= enc.length && at < 0; i++)
            if (Arrays.equals(enc, i, i + orig.length, orig, 0, orig.length)) at = i;
        System.arraycopy(sig, 0, enc, at, sig.length);
        return new TimeStampToken(new CMSSignedData(enc));
    }

    static boolean validates(TimeStampToken tok, X509CertificateHolder holder) {
        try {
            tok.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(holder));
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // --------------------------------------------------------------- make-tsa
    static void makeTsa(String alg, String caKey, String caPem, String prefix) throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance(alg, "BC").generateKeyPair();
        Files.write(Path.of(prefix + ".p8"), kp.getPrivate().getEncoded());
        X509Certificate ca = certFile(caPem);
        PrivateKey caPriv = privateKey(pem(caKey));
        JcaX509ExtensionUtils u = new JcaX509ExtensionUtils();
        byte[] serial = new byte[16];
        new SecureRandom().nextBytes(serial);
        serial[0] = (byte) ((serial[0] & 0x7f) | 1);
        Date now = new Date();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(ca, new BigInteger(serial), now,
                new Date(now.getTime() + 1825L * 86400 * 1000),
                new X500Name("O=PQC TSA Test,CN=Test TSA " + alg + " (Bouncy Castle)"), kp.getPublic());
        b.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, new BasicConstraints(false));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.subjectKeyIdentifier, false, u.createSubjectKeyIdentifier(kp.getPublic()));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.authorityKeyIdentifier, false, u.createAuthorityKeyIdentifier(ca));
        ContentSigner cs = new JcaContentSignerBuilder(caPriv.getAlgorithm()).setProvider("BC").build(caPriv);
        byte[] der = b.build(cs).getEncoded();
        Files.write(Path.of(prefix + ".der"), der);
        X509Certificate c = cert(der);
        c.verify(ca.getPublicKey(), "BC");
        System.out.println("  " + alg + "：BC で鍵と TSA 証明書を作りました（" + prefix + ".der、SPKI の OID "
                + SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()).getAlgorithm().getAlgorithm() + "）");
    }

    // ------------------------------------------------------------------ stamp
    static void stamp(String prefix, String alg, String tsq, String tsrOut, String caPem) throws Exception {
        PrivateKey key = privateKey(Files.readAllBytes(Path.of(prefix + ".p8")));
        X509Certificate c = cert(Files.readAllBytes(Path.of(prefix + ".der")));
        TimeStampRequest req = new TimeStampRequest(Files.readAllBytes(Path.of(tsq)));
        DigestCalculatorProvider dcp = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        SignerInfoGenerator sig = new JcaSimpleSignerInfoGeneratorBuilder().setProvider("BC").build(alg, key, c);
        TimeStampTokenGenerator g = new TimeStampTokenGenerator(sig,
                dcp.get(new AlgorithmIdentifier(org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha512)),
                req.getReqPolicy() != null ? req.getReqPolicy() : new ASN1ObjectIdentifier("0.1.2.9.1"));
        g.addCertificates(new JcaCertStore(caPem.equals("-") ? List.of(c) : List.of(c, certFile(caPem))));
        TimeStampResponseGenerator rg = new TimeStampResponseGenerator(g, TSPAlgorithms.ALLOWED);
        TimeStampResponse resp = rg.generate(req, new BigInteger(64, new SecureRandom()), new Date());
        Files.write(Path.of(tsrOut), resp.getEncoded());
        SignerInformation si = resp.getTimeStampToken().toCMSSignedData().getSignerInfos().getSigners().iterator().next();
        System.out.println("  BC が発行しました：" + tsrOut + "（" + resp.getEncoded().length + " バイト、digestAlgorithm "
                + si.getDigestAlgOID() + "、CMSAlgorithmProtection "
                + (si.getSignedAttributes().get(CMSAttributes.cmsAlgorithmProtect) != null ? "あり" : "なし") + "）");
    }

    public static void main(String[] a) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        switch (a[0]) {
            case "vectors" -> vectors(a[1]);
            case "verify-tsr" -> verifyTsr(a[1], a[2], a[3], a[4]);
            case "make-tsa" -> makeTsa(a[1], a[2], a[3], a[4]);
            case "stamp" -> stamp(a[1], a[2], a[3], a[4], a[5]);
            case "query" -> query(a[1], a[2], a[3]);
            default -> throw new IllegalArgumentException(a[0]);
        }
        if (fails > 0) {
            System.out.println("  FAIL " + fails + " 件");
            System.exit(1);
        }
    }
}
