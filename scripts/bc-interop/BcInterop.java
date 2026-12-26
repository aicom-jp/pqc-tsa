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
//   make-root  <alg> <出力の接頭辞>                     BC で自己署名のルート CA を作る（<接頭辞>.p8・.der・.pem）
//   issue-tsa  <ca.p8> <ca.pem> <spki.der> <接頭辞>    公開鍵（SPKI）に TSA 証明書を発行する
//   spki-info  <spki.der>                              公開鍵の SPKI の形を表示する
//   xmss-vectors <組,...> <skip> <out>                 XMSS・XMSS^MT の試験データ（公開鍵、メッセージ、署名）を書く
//   xmss-verify-vectors <file>                         pqctsa が作った XMSS・XMSS^MT の署名を BC で検証する
//
// <alg> は BC のアルゴリズム名か、HSS/LMS の "LMS:H10/W8,H5/W2"（上の層から。SHA-256、n = 32）、
// XMSS・XMSS^MT の "XMSS:SHA2_10_256"・"XMSSMT:SHA2_20d2_256"（BC の XMSSParameterSpec・XMSSMTParameterSpec の定数の名前）。
// make-tsa の <ca.key> は PEM（試験用 PKI）か、BC の PKCS#8 の DER（make-root の .p8）。
// BC の LMS の秘密鍵は署名で状態が進むので、署名したら .p8 を書き直す。
//
// 試験用（本番には使わない）。BC の版は scripts/interop-bc.sh が決める。
import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.AlgorithmParameterSpec;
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
        tok.validate(verifier(holder));
        check("トークンの署名を検証できる（TimeStampToken.validate：ESSCertIDv2 の照合を含む"
                + (holder.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm().getId().startsWith("1.3.6.1.5.5.7.6.3")
                        ? "。XMSS は名前の対応を差し替えた検証の部品" : "") + "）", true);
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
    /** 署名の検証の部品。XMSS・XMSS^MT の証明書なら、署名方式の名前の対応を差し替える：
     *  BC 1.87 の標準の部品（JcaSimpleSignerInfoVerifierBuilder）は「SHA256with1.3.6.1.5.5.7.6.34」という名前を作って
     *  失敗し、BC 自身が発行した XMSS のトークンも検証できない。名前を "XMSS"・"XMSSMT"（前もってハッシュしない）にすれば、
     *  BC の XMSS の検証で確かめられる */
    static SignerInformationVerifier verifier(X509CertificateHolder holder) throws Exception {
        String keyOid = holder.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm().getId();
        String xmss = keyOid.equals("1.3.6.1.5.5.7.6.34") ? "XMSS" : keyOid.equals("1.3.6.1.5.5.7.6.35") ? "XMSSMT" : null;
        if (xmss == null) return new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(holder);
        CMSSignatureAlgorithmNameGenerator names = (digest, sig) -> sig.getAlgorithm().getId().equals(keyOid)
                ? xmss : new DefaultCMSSignatureAlgorithmNameGenerator().getSignatureName(digest, sig);
        return new SignerInformationVerifier(names, new DefaultSignatureAlgorithmIdentifierFinder(),
                new JcaContentVerifierProviderBuilder().setProvider("BC").build(holder),
                new JcaDigestCalculatorProviderBuilder().setProvider("BC").build());
    }

    static String whyRejected(TimeStampToken tok, X509CertificateHolder holder) {
        try {
            tok.validate(verifier(holder));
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
            tok.validate(verifier(holder));
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // --------------------------------------------------------------- make-tsa
    static void makeTsa(String alg, String caKey, String caPem, String prefix) throws Exception {
        KeyPair kp = generate(alg);
        Files.write(Path.of(prefix + ".p8"), kp.getPrivate().getEncoded());
        X509Certificate ca = certFile(caPem);
        byte[] caRaw = Files.readAllBytes(Path.of(caKey));
        boolean caPemKey = new String(caRaw, 0, Math.min(caRaw.length, 11)).startsWith("-----BEGIN");
        PrivateKey caPriv = privateKey(caPemKey ? pem(caKey) : caRaw);
        JcaX509ExtensionUtils u = new JcaX509ExtensionUtils();
        byte[] serial = new byte[16];
        new SecureRandom().nextBytes(serial);
        serial[0] = (byte) ((serial[0] & 0x7f) | 1);
        Date now = new Date();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(ca, new BigInteger(serial), now,
                new Date(now.getTime() + 1825L * 86400 * 1000),
                new X500Name("O=PQC TSA Test,CN=Test TSA " + alg.replace(",", " ") + " (Bouncy Castle)"), kp.getPublic());
        b.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, new BasicConstraints(false));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.subjectKeyIdentifier, false, u.createSubjectKeyIdentifier(kp.getPublic()));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.authorityKeyIdentifier, false, u.createAuthorityKeyIdentifier(ca));
        ContentSigner cs = new JcaContentSignerBuilder(caPriv.getAlgorithm()).setProvider("BC").build(caPriv);
        byte[] der = b.build(cs).getEncoded();
        if (!caPemKey) Files.write(Path.of(caKey), caPriv.getEncoded());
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
        // BC 1.87 は LMS・XMSS の digestAlgorithm を決められないので、木のハッシュを指定する
        // （LMS は RFC 9708 5 章のとおり SHA-256。XMSS には CMS での使い方の規格がないので、同じ考え方で木のハッシュ）
        ASN1ObjectIdentifier treeDigest = alg.equals("LMS") ? org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256
                : alg.startsWith("XMSS") ? xmssTreeDigest(key) : null;
        SignerInfoGenerator sig = treeDigest != null
                ? new JcaSignerInfoGeneratorBuilder(dcp)
                        .setContentDigest(new AlgorithmIdentifier(treeDigest))
                        .build(new JcaContentSignerBuilder(alg).setProvider("BC").build(key), c)
                : new JcaSimpleSignerInfoGeneratorBuilder().setProvider("BC").build(alg, key, c);
        TimeStampTokenGenerator g = new TimeStampTokenGenerator(sig,
                dcp.get(new AlgorithmIdentifier(org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha512)),
                req.getReqPolicy() != null ? req.getReqPolicy() : new ASN1ObjectIdentifier("0.1.2.9.1"));
        g.addCertificates(new JcaCertStore(caPem.equals("-") ? List.of(c) : List.of(c, certFile(caPem))));
        TimeStampResponseGenerator rg = new TimeStampResponseGenerator(g, TSPAlgorithms.ALLOWED);
        TimeStampResponse resp = rg.generate(req, new BigInteger(64, new SecureRandom()), new Date());
        // BC の LMS の秘密鍵は署名で状態が進むので、使った後の鍵を書き直す（同じ葉を 2 回使わない）
        Files.write(Path.of(prefix + ".p8"), key.getEncoded());
        Files.write(Path.of(tsrOut), resp.getEncoded());
        SignerInformation si = resp.getTimeStampToken().toCMSSignedData().getSignerInfos().getSigners().iterator().next();
        System.out.println("  BC が発行しました：" + tsrOut + "（" + resp.getEncoded().length + " バイト、digestAlgorithm "
                + si.getDigestAlgOID() + "、CMSAlgorithmProtection "
                + (si.getSignedAttributes().get(CMSAttributes.cmsAlgorithmProtect) != null ? "あり" : "なし") + "）");
    }


    /** XMSS・XMSS^MT の試験データを作る：組ごとに BC で鍵を作り、<skip> 回署名して番号を進めてから、
     *  メッセージに署名する。1 行に「組 公開鍵 メッセージ 署名」（16 進。公開鍵は RFC 8391 のバイト列）を書く */
    static void xmssVectors(String sets, int skip, String out) throws Exception {
        StringBuilder sb = new StringBuilder();
        for (String set : sets.split(",")) {
            KeyPair kp = generate(set);
            String alg = set.startsWith("XMSSMT:") ? "XMSSMT" : "XMSS";
            Signature s = Signature.getInstance(alg, "BC");
            byte[] msg = ("PQC TSA XMSS test vector " + set).getBytes("UTF-8");
            byte[] sig = null;
            for (int i = 0; i <= skip; i++) {
                s.initSign(kp.getPrivate());
                s.update(msg);
                sig = s.sign();
            }
            byte[] pk = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()).getPublicKeyData().getBytes();
            s.initVerify(kp.getPublic());
            s.update(msg);
            check(set + "：BC で検証できる", s.verify(sig));
            sb.append(set).append(' ').append(org.bouncycastle.util.encoders.Hex.toHexString(pk)).append(' ')
                    .append(org.bouncycastle.util.encoders.Hex.toHexString(msg)).append(' ')
                    .append(org.bouncycastle.util.encoders.Hex.toHexString(sig)).append('\n');
            System.out.println("    " + set + "：公開鍵 " + pk.length + " バイト、署名 " + sig.length + " バイト");
        }
        Files.writeString(Path.of(out), sb.toString());
    }

    /** pqctsa が作った XMSS・XMSS^MT の署名（1 行に「組 公開鍵 メッセージ 署名」、組は XMSS-SHA2_10_256 の形）を
     *  BC で検証する。n = 24 の組（_192）は、BC 1.87 が SP 800-208 と違うので、検証できないことを確かめる */
    static void xmssVerifyVectors(String path) throws Exception {
        for (String line : Files.readAllLines(Path.of(path))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            String[] f = line.split(" ");
            boolean mt = f[0].startsWith("XMSSMT-");
            byte[] pk = org.bouncycastle.util.encoders.Hex.decode(f[1]);
            byte[] msg = org.bouncycastle.util.encoders.Hex.decode(f[2]);
            byte[] sig = org.bouncycastle.util.encoders.Hex.decode(f[3]);
            byte[] spki = new SubjectPublicKeyInfo(new AlgorithmIdentifier(
                    new ASN1ObjectIdentifier(mt ? "1.3.6.1.5.5.7.6.35" : "1.3.6.1.5.5.7.6.34")), pk).getEncoded();
            PublicKey pub = KeyFactory.getInstance(mt ? "XMSSMT" : "XMSS", "BC")
                    .generatePublic(new java.security.spec.X509EncodedKeySpec(spki));
            Signature s = Signature.getInstance(mt ? "XMSSMT" : "XMSS", "BC");
            s.initVerify(pub);
            s.update(msg);
            boolean ok;
            try { ok = s.verify(sig); } catch (Exception e) { ok = false; }
            if (f[0].endsWith("_192")) {
                check(f[0] + "：BC 1.87 では検証できない（BC の n = 24 は SP 800-208 と違う）", !ok);
            } else {
                check(f[0] + "：pqctsa の署名を BC で検証できる（" + sig.length + " バイト）", ok);
            }
        }
    }

    /** XMSS・XMSS^MT の鍵の木のハッシュ（SHA-256・SHA-512・SHAKE128・SHAKE256）の OID */
    static ASN1ObjectIdentifier xmssTreeDigest(PrivateKey key) {
        String d = key instanceof org.bouncycastle.pqc.jcajce.interfaces.XMSSKey x
                ? x.getTreeDigest() : ((org.bouncycastle.pqc.jcajce.interfaces.XMSSMTKey) key).getTreeDigest();
        // SP 800-208 の組は "SHA256/192"・"SHAKE256/256"・"SHAKE256/192" の形（/ の後ろは n のビット数）
        return switch (d.replaceAll("/.*", "")) {
            case "SHA256" -> org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256;
            case "SHA512" -> org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha512;
            case "SHAKE128" -> org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_shake128;
            case "SHAKE256" -> org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_shake256;
            default -> throw new IllegalArgumentException("XMSS の木のハッシュを知りません: " + d);
        };
    }

    // ------------------------------------------------------------- HSS/LMS
    /** "H10/W8,H5/W2" の形（上の層から）を BC の鍵の生成の指定にする（SHA-256、n = 32） */
    static AlgorithmParameterSpec lmsSpec(String levels) {
        List<org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec> specs = new ArrayList<>();
        for (String l : levels.split(",")) {
            String[] hw = l.trim().toUpperCase().split("/");
            try {
                specs.add(new org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec(
                        (org.bouncycastle.crypto.params.LMSigParameters) org.bouncycastle.crypto.params.LMSigParameters.class
                                .getField("lms_sha256_n32_h" + hw[0].substring(1)).get(null),
                        (org.bouncycastle.crypto.params.LMOtsParameters) org.bouncycastle.crypto.params.LMOtsParameters.class
                                .getField("sha256_n32_w" + hw[1].substring(1)).get(null)));
            } catch (ReflectiveOperationException e) {
                throw new IllegalArgumentException("LMS の型を知りません: " + l, e);
            }
        }
        return specs.size() == 1 ? specs.get(0)
                : new org.bouncycastle.jcajce.spec.LMSHSSKeyGenParameterSpec(
                        specs.toArray(new org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec[0]));
    }

    /** 鍵を作る。"LMS:H10/W8,H5/W2" の形なら HSS/LMS、"XMSS:SHA2_10_256"・"XMSSMT:SHA2_20d2_256" なら XMSS・XMSS^MT
     *  （BC の XMSSParameterSpec・XMSSMTParameterSpec の定数の名前）、ほかは BC のアルゴリズム名 */
    static KeyPair generate(String alg) throws Exception {
        if (alg.startsWith("XMSS:") || alg.startsWith("XMSSMT:")) {
            boolean mt = alg.startsWith("XMSSMT:");
            String set = alg.substring(alg.indexOf(':') + 1);
            KeyPairGenerator g = KeyPairGenerator.getInstance(mt ? "XMSSMT" : "XMSS", "BC");
            g.initialize((AlgorithmParameterSpec) (mt ? org.bouncycastle.pqc.jcajce.spec.XMSSMTParameterSpec.class
                    .getField("XMSSMT_" + set).get(null)
                    : org.bouncycastle.pqc.jcajce.spec.XMSSParameterSpec.class.getField(set).get(null)), new SecureRandom());
            long t = System.nanoTime();
            KeyPair kp = g.generateKeyPair();
            System.out.println("  BC で " + alg + " の鍵を作りました（" + (System.nanoTime() - t) / 1_000_000 + " ms）");
            return kp;
        }
        if (alg.startsWith("LMS:")) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("LMS", "BC");
            g.initialize(lmsSpec(alg.substring(4)), new SecureRandom());
            long t = System.nanoTime();
            KeyPair kp = g.generateKeyPair();
            System.out.println("  BC で " + alg + " の鍵を作りました（" + (System.nanoTime() - t) / 1_000_000 + " ms）");
            return kp;
        }
        return KeyPairGenerator.getInstance(alg, "BC").generateKeyPair();
    }

    /** 自己署名のルート CA を作る（<接頭辞>.p8・.der・.pem）。HSS/LMS のルートは RFC 9802 の付録 A と同じ keyUsage */
    static void makeRoot(String alg, String prefix) throws Exception {
        KeyPair kp = generate(alg);
        Files.write(Path.of(prefix + ".p8"), kp.getPrivate().getEncoded());
        JcaX509ExtensionUtils u = new JcaX509ExtensionUtils();
        X500Name name = new X500Name("O=PQC TSA Test,CN=Test Root " + alg.replace(",", " ") + " (Bouncy Castle)");
        Date now = new Date();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(now.getTime()), now,
                new Date(now.getTime() + 3650L * 86400 * 1000), name, kp.getPublic());
        b.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, new BasicConstraints(true));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.subjectKeyIdentifier, false, u.createSubjectKeyIdentifier(kp.getPublic()));
        PrivateKey priv = kp.getPrivate();
        ContentSigner cs = new JcaContentSignerBuilder(priv.getAlgorithm()).setProvider("BC").build(priv);
        byte[] der = b.build(cs).getEncoded();
        // BC の LMS の秘密鍵は署名で状態が進むので、使った後の鍵を書き直す
        Files.write(Path.of(prefix + ".p8"), priv.getEncoded());
        writeCert(prefix, der);
        X509Certificate c = cert(der);
        c.verify(c.getPublicKey(), "BC");
        System.out.println("  " + alg + "：BC でルート CA を作りました（" + prefix + ".der、署名 "
                + c.getSigAlgName() + "、" + c.getSignature().length + " バイト）");
    }

    static void writeCert(String prefix, byte[] der) throws IOException {
        Files.write(Path.of(prefix + ".der"), der);
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der);
        Files.writeString(Path.of(prefix + ".pem"), "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n");
    }

    /** 公開鍵（SPKI の DER）に TSA 証明書を発行する（CA の鍵は BC の PKCS#8。LMS なら使った後の鍵を書き直す） */
    static void issueTsa(String caP8, String caPem, String spkiDer, String prefix) throws Exception {
        byte[] spki = Files.readAllBytes(Path.of(spkiDer));
        String oid = SubjectPublicKeyInfo.getInstance(spki).getAlgorithm().getAlgorithm().getId();
        PublicKey pub = KeyFactory.getInstance(oid, "BC").generatePublic(new java.security.spec.X509EncodedKeySpec(spki));
        PrivateKey caPriv = privateKey(Files.readAllBytes(Path.of(caP8)));
        X509Certificate ca = certFile(caPem);
        byte[] der = tsaCert(ca, caPriv, pub, "Test TSA " + oid + " (issued by Bouncy Castle)");
        Files.write(Path.of(caP8), caPriv.getEncoded());
        writeCert(prefix, der);
        X509Certificate c = cert(der);
        c.verify(ca.getPublicKey(), "BC");
        System.out.println("  BC が TSA 証明書を発行しました（" + prefix + ".der、公開鍵 " + oid + "、CA の署名 " + c.getSigAlgName() + "）");
    }

    static byte[] tsaCert(X509Certificate ca, PrivateKey caPriv, PublicKey pub, String cn) throws Exception {
        JcaX509ExtensionUtils u = new JcaX509ExtensionUtils();
        byte[] serial = new byte[16];
        new SecureRandom().nextBytes(serial);
        serial[0] = (byte) ((serial[0] & 0x7f) | 1);
        Date now = new Date();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(ca, new BigInteger(serial), now,
                new Date(now.getTime() + 1825L * 86400 * 1000), new X500Name("O=PQC TSA Test,CN=" + cn), pub);
        b.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, new BasicConstraints(false));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.subjectKeyIdentifier, false, u.createSubjectKeyIdentifier(pub));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.authorityKeyIdentifier, false, u.createAuthorityKeyIdentifier(ca));
        ContentSigner cs = new JcaContentSignerBuilder(caPriv.getAlgorithm()).setProvider("BC").build(caPriv);
        return b.build(cs).getEncoded();
    }

    /** 公開鍵を SPKI の DER で書く（pqctsa の lms-keygen と同じ形か確かめるため、生の公開鍵の長さも出す） */
    static void spkiInfo(String spkiDer) throws Exception {
        SubjectPublicKeyInfo s = SubjectPublicKeyInfo.getInstance(Files.readAllBytes(Path.of(spkiDer)));
        System.out.println("    SPKI：OID " + s.getAlgorithm().getAlgorithm() + "、parameters "
                + (s.getAlgorithm().getParameters() == null ? "なし" : "あり") + "、公開鍵 " + s.getPublicKeyData().getBytes().length + " バイト");
    }
    public static void main(String[] a) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        switch (a[0]) {
            case "vectors" -> vectors(a[1]);
            case "verify-tsr" -> verifyTsr(a[1], a[2], a[3], a[4]);
            case "make-tsa" -> makeTsa(a[1], a[2], a[3], a[4]);
            case "stamp" -> stamp(a[1], a[2], a[3], a[4], a[5]);
            case "query" -> query(a[1], a[2], a[3]);
            case "make-root" -> makeRoot(a[1], a[2]);
            case "issue-tsa" -> issueTsa(a[1], a[2], a[3], a[4]);
            case "spki-info" -> spkiInfo(a[1]);
            case "xmss-vectors" -> xmssVectors(a[1], Integer.parseInt(a[2]), a[3]);
            case "xmss-verify-vectors" -> xmssVerifyVectors(a[1]);
            default -> throw new IllegalArgumentException(a[0]);
        }
        if (fails > 0) {
            System.out.println("  FAIL " + fails + " 件");
            System.exit(1);
        }
    }
}
