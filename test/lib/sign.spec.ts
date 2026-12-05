import crypto from 'crypto';
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { sign } from '../../lib/sign';
import { validateSignature } from '../../lib/validateSignature';
import { stripCertHeaderAndFooter } from '../../lib/cert';
import { thumbprint } from '../../lib/utils';
import { registerAlgorithms, signDetached, signingAlgorithmFor } from '../../lib/algorithms';
import { SignedXml } from 'xml-crypto';
import fs from 'fs';

const validXml =
  '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Issuer>me</saml:Issuer></saml:Assertion>';
const signingKey = fs.readFileSync('./test/assets/certificates/testIdpKey.pem').toString();
const publicKey = fs.readFileSync('./test/assets/certificates/testIdpCert.crt').toString();

describe('sign.ts', function () {
  it('should sign valid XML', function () {
    const signed = sign(validXml, signingKey, publicKey, '/*[local-name(.)="Assertion"]');
    assert(signed);
    assert(signed.includes('Signature'));
  });

  it('should throw error if xml is missing', function () {
    assert.throws(() => sign('', signingKey, publicKey, ''), /Please specify xml/);
  });

  it('should throw error if signingKey is missing', function () {
    assert.throws(() => sign(validXml, '', publicKey, ''), /Please specify signingKey/);
  });
});

describe('sign.ts output', function () {
  const cert = fs.readFileSync('./test/assets/certificates/testIdpCert.crt').toString();
  const key = fs.readFileSync('./test/assets/certificates/testIdpKey.pem').toString();
  const assertionXPath = '/*[local-name(.)="Assertion"]';

  it('uses RSA-SHA256, SHA-256 digests and places the Signature right after the Issuer', function () {
    const signed = sign(validXml, key, cert, assertionXPath);
    assert(
      signed.includes('<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>')
    );
    assert(signed.includes('<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'));
    assert(/<\/saml:Issuer><Signature /.test(signed));
  });

  it('verifies against the configured certificate', function () {
    const signed = sign(validXml, key, cert, assertionXPath);
    assert(validateSignature(signed, cert, null));
  });

  it('embeds a KeyInfo certificate that matches the signing certificate thumbprint', function () {
    const signed = sign(validXml, key, cert, assertionXPath);
    const signedReference = validateSignature(signed, null, thumbprint(stripCertHeaderAndFooter(cert)));
    assert(signedReference);
  });

  it('does not verify after the signed content changes', function () {
    const signed = sign(validXml, key, cert, assertionXPath);
    assert.throws(() => validateSignature(signed.replace('>me<', '>you<'), cert, null), {
      message: 'invalid signature: the signature does not verify',
    });
  });
});

describe('sign.ts algorithm choice', function () {
  const assertionXPath = '/*[local-name(.)="Assertion"]';
  const asset = (name: string) => fs.readFileSync(`./test/assets/certificates/${name}`).toString();

  const ecdsaCases = [
    { curve: 'P-256', file: 'ecdsaP256', hash: 'sha256', digest: 'xmlenc#sha256', rsLength: 64 },
    { curve: 'P-384', file: 'ecdsaP384', hash: 'sha384', digest: 'xmldsig-more#sha384', rsLength: 96 },
    { curve: 'P-521', file: 'ecdsaP521', hash: 'sha512', digest: 'xmlenc#sha512', rsLength: 132 },
  ];

  for (const { curve, file, hash, digest, rsLength } of ecdsaCases) {
    describe(`ECDSA ${curve}`, function () {
      const key = asset(`${file}Key.pem`);
      const cert = asset(`${file}Cert.crt`);

      it(`uses ECDSA-${hash.toUpperCase()} with a matching digest`, function () {
        const signed = sign(validXml, key, cert, assertionXPath);
        assert(
          signed.includes(
            `<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-${hash}"/>`
          )
        );
        assert(signed.includes(`<DigestMethod Algorithm="http://www.w3.org/2001/04/${digest}"/>`));
      });

      it('writes the signature as r || s, not DER', function () {
        const signed = sign(validXml, key, cert, assertionXPath);
        const value = /<SignatureValue>([^<]+)<\/SignatureValue>/.exec(signed)![1];
        assert.strictEqual(Buffer.from(value, 'base64').length, rsLength);
      });

      it('verifies against the signing certificate and its thumbprint', function () {
        const signed = sign(validXml, key, cert, assertionXPath);
        assert(validateSignature(signed, cert, null));
        assert(validateSignature(signed, null, thumbprint(stripCertHeaderAndFooter(cert))));
      });

      it('does not verify after the signed content changes', function () {
        const signed = sign(validXml, key, cert, assertionXPath);
        assert.throws(() => validateSignature(signed.replace('>me<', '>you<'), cert, null), {
          message: 'invalid signature: the signature does not verify',
        });
      });
    });
  }

  it('does not verify an ECDSA signature against another certificate', function () {
    const signed = sign(validXml, asset('ecdsaP384Key.pem'), asset('ecdsaP384Cert.crt'), assertionXPath);
    assert.throws(() => validateSignature(signed, asset('ecdsaP256Cert.crt'), null), {
      message: /^invalid signature: the signature value .* is incorrect$/,
    });
  });

  it('does not verify an ECDSA-labelled signature with an RSA certificate', function () {
    const cert = asset('testIdpCert.crt');
    const sig = new SignedXml({
      privateKey: asset('testIdpKey.pem'),
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256',
      canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    });
    registerAlgorithms(sig);
    sig.addReference({
      xpath: assertionXPath,
      transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'],
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    });
    sig.computeSignature(validXml);
    assert.throws(() => validateSignature(sig.getSignedXml(), cert, null), {
      message: /^invalid signature: the signature value .* is incorrect$/,
    });
  });

  it('rejects ECDSA when the allowlist names only RSA', function () {
    const cert = asset('ecdsaP256Cert.crt');
    const signed = sign(validXml, asset('ecdsaP256Key.pem'), cert, assertionXPath);
    assert.throws(
      () =>
        validateSignature(signed, cert, null, {
          allowedSignatureAlgorithms: ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'],
        }),
      { message: /signature algorithm '.*ecdsa-sha256' is not allowed/ }
    );
  });

  it('accepts a SHA-384 digest only when the allowlist names it', function () {
    const cert = asset('ecdsaP384Cert.crt');
    const signed = sign(validXml, asset('ecdsaP384Key.pem'), cert, assertionXPath);
    const allowedSignatureAlgorithms = ['http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384'];
    assert(
      validateSignature(signed, cert, null, {
        allowedSignatureAlgorithms,
        allowedHashAlgorithms: ['http://www.w3.org/2001/04/xmldsig-more#sha384'],
      })
    );
    assert.throws(
      () =>
        validateSignature(signed, cert, null, {
          allowedSignatureAlgorithms,
          allowedHashAlgorithms: ['http://www.w3.org/2001/04/xmlenc#sha256'],
        }),
      { message: /digest algorithm '.*sha384' is not allowed/ }
    );
  });

  describe('RSA-PSS', function () {
    const pssCases = [
      { name: 'an unrestricted key', file: 'rsaPss', hash: 'sha256', digest: 'xmlenc#sha256' },
      {
        name: 'a key restricted to SHA-384',
        file: 'rsaPssSha384',
        hash: 'sha384',
        digest: 'xmldsig-more#sha384',
      },
    ];

    for (const { name, file, hash, digest } of pssCases) {
      describe(name, function () {
        const key = asset(`${file}Key.pem`);
        const cert = asset(`${file}Cert.crt`);

        it(`uses ${hash.toUpperCase()}-RSA-MGF1, not the PKCS#1 v1.5 label`, function () {
          const signed = sign(validXml, key, cert, assertionXPath);
          assert(
            signed.includes(
              `<SignatureMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#${hash}-rsa-MGF1"/>`
            )
          );
          assert(signed.includes(`<DigestMethod Algorithm="http://www.w3.org/2001/04/${digest}"/>`));
        });

        it('verifies against the signing certificate', function () {
          assert(validateSignature(sign(validXml, key, cert, assertionXPath), cert, null));
        });

        it('does not verify after the signed content changes', function () {
          const signed = sign(validXml, key, cert, assertionXPath);
          assert.throws(() => validateSignature(signed.replace('>me<', '>you<'), cert, null), {
            message: 'invalid signature: the signature does not verify',
          });
        });
      });
    }

    it('does not verify an RSA-PSS-labelled signature with an EC certificate', function () {
      const sig = new SignedXml({
        privateKey: asset('ecdsaP256Key.pem'),
        signatureAlgorithm: 'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1',
        canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
      });
      registerAlgorithms(sig);
      sig.addReference({
        xpath: assertionXPath,
        transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'],
        digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
      });
      sig.computeSignature(validXml);
      assert.throws(() => validateSignature(sig.getSignedXml(), asset('ecdsaP256Cert.crt'), null), {
        message: /^invalid signature: the signature value .* is incorrect$/,
      });
    });

    it('does not verify with a certificate whose key fixes MGF1 to another hash', function () {
      const sig = new SignedXml({
        privateKey: asset('rsaPssMgf1Sha1Key.pem'),
        signatureAlgorithm: 'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1',
        canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
      });
      registerAlgorithms(sig);
      sig.addReference({
        xpath: assertionXPath,
        transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'],
        digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
      });
      sig.computeSignature(validXml);
      assert.throws(() => validateSignature(sig.getSignedXml(), asset('rsaPssMgf1Sha1Cert.crt'), null), {
        message: /^invalid signature: the signature value .* is incorrect$/,
      });
    });

    it('does not verify with a certificate whose key fixes another message hash', function () {
      const cert = asset('rsaPssSha384Cert.crt');
      const relabelled = sign(validXml, asset('rsaPssSha384Key.pem'), cert, assertionXPath).replace(
        'sha384-rsa-MGF1',
        'sha256-rsa-MGF1'
      );
      assert.throws(() => validateSignature(relabelled, cert, null), {
        message: /^invalid signature: the signature value .* is incorrect$/,
      });
    });

    it('refuses a key whose MGF1 hash differs from its message hash', function () {
      assert.throws(() => sign(validXml, asset('rsaPssMgf1Sha1Key.pem'), publicKey, assertionXPath), {
        message: "Unsupported signing key: RSA-PSS key requires MGF1 with 'sha1', but its hash is 'sha256'",
      });
    });

    it('refuses a key whose minimum salt is longer than its digest', function () {
      assert.throws(() => sign(validXml, asset('rsaPssSalt64Key.pem'), publicKey, assertionXPath), {
        message:
          'Unsupported signing key: RSA-PSS key requires a salt of at least 64 bytes, but sha256 uses 32',
      });
    });
  });

  for (const { name, file } of [
    { name: 'EC', file: 'ecdsaP256' },
    { name: 'RSA-PSS', file: 'rsaPss' },
  ]) {
    it(`still verifies a signature an earlier version made with an ${name} key under the rsa-sha256 label`, function () {
      const sig = new SignedXml({
        privateKey: asset(`${file}Key.pem`),
        signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
        canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
      });
      sig.addReference({
        xpath: assertionXPath,
        transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'],
        digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
      });
      sig.computeSignature(validXml);
      assert(validateSignature(sig.getSignedXml(), asset(`${file}Cert.crt`), null));
    });
  }

  describe('signDetached', function () {
    const verifierFor = (signatureAlgorithm: string) => {
      const registry = new SignedXml();
      registerAlgorithms(registry);
      return new registry.SignatureAlgorithms[signatureAlgorithm]();
    };
    const message = 'SAMLRequest=fZJNT8MwDIb%2FSpX7mjZb2RqtlYp2QBoS0sTB&RelayState=abc&SigAlg=x';

    const cases = [
      { name: 'RSA', key: 'testIdpKey.pem', cert: 'testIdpCert.crt' },
      { name: 'RSA-PSS', key: 'rsaPssKey.pem', cert: 'rsaPssCert.crt' },
      { name: 'ECDSA P-256', key: 'ecdsaP256Key.pem', cert: 'ecdsaP256Cert.crt', rsLength: 64 },
      { name: 'ECDSA P-384', key: 'ecdsaP384Key.pem', cert: 'ecdsaP384Cert.crt', rsLength: 96 },
      { name: 'ML-DSA-65', key: 'mldsa65Key.pem', cert: 'mldsa65Cert.crt' },
    ];

    for (const { name, key, cert, rsLength } of cases) {
      it(`signs with ${name} the way its SignatureMethod URI requires`, function () {
        const { signatureAlgorithm, signature } = signDetached(message, asset(key));
        assert.strictEqual(signatureAlgorithm, signingAlgorithmFor(asset(key)).signatureAlgorithm);
        assert(verifierFor(signatureAlgorithm).verifySignature(message, asset(cert), signature));
        if (rsLength) {
          assert.strictEqual(Buffer.from(signature, 'base64').length, rsLength);
        }
      });
    }

    it('accepts a KeyObject', function () {
      const keyObject = crypto.createPrivateKey(asset('ecdsaP256Key.pem'));
      const { signatureAlgorithm, signature } = signDetached(Buffer.from(message), keyObject);
      assert(verifierFor(signatureAlgorithm).verifySignature(message, asset('ecdsaP256Cert.crt'), signature));
    });
  });

  it('reports the algorithm for a key, for signing outside XML', function () {
    assert.deepStrictEqual(signingAlgorithmFor(signingKey), {
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    });
    assert.deepStrictEqual(signingAlgorithmFor(asset('ecdsaP384Key.pem')), {
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384',
      digestAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#sha384',
    });
    assert.deepStrictEqual(signingAlgorithmFor(asset('mldsa65Key.pem')), {
      signatureAlgorithm: 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65',
      digestAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#sha384',
    });
  });

  const mlDsaCases = [
    { parameterSet: '44', digest: 'xmlenc#sha256', signatureLength: 2420 },
    { parameterSet: '65', digest: 'xmldsig-more#sha384', signatureLength: 3309 },
    { parameterSet: '87', digest: 'xmlenc#sha512', signatureLength: 4627 },
  ];

  for (const { parameterSet, digest, signatureLength } of mlDsaCases) {
    describe(`ML-DSA-${parameterSet}`, function () {
      const key = asset(`mldsa${parameterSet}Key.pem`);
      const cert = asset(`mldsa${parameterSet}Cert.crt`);

      it('uses the ML-DSA signature method and a matching digest', function () {
        const signed = sign(validXml, key, cert, assertionXPath);
        assert(
          signed.includes(
            `<SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-${parameterSet}"/>`
          )
        );
        assert(signed.includes(`<DigestMethod Algorithm="http://www.w3.org/2001/04/${digest}"/>`));
      });

      it('writes the fixed-length FIPS 204 signature', function () {
        const signed = sign(validXml, key, cert, assertionXPath);
        const value = /<SignatureValue>([^<]+)<\/SignatureValue>/.exec(signed)![1];
        assert.strictEqual(Buffer.from(value, 'base64').length, signatureLength);
      });

      it('verifies against the signing certificate and its thumbprint', function () {
        const signed = sign(validXml, key, cert, assertionXPath);
        assert(validateSignature(signed, cert, null));
        assert(validateSignature(signed, null, thumbprint(stripCertHeaderAndFooter(cert))));
      });

      it('does not verify after the signed content changes', function () {
        const signed = sign(validXml, key, cert, assertionXPath);
        assert.throws(() => validateSignature(signed.replace('>me<', '>you<'), cert, null), {
          message: 'invalid signature: the signature does not verify',
        });
      });
    });
  }

  it('does not verify an ML-DSA signature against a certificate of another parameter set', function () {
    const signed = sign(validXml, asset('mldsa65Key.pem'), asset('mldsa65Cert.crt'), assertionXPath);
    assert.throws(() => validateSignature(signed, asset('mldsa44Cert.crt'), null), {
      message: /^invalid signature: the signature value .* is incorrect$/,
    });
  });

  it('does not verify an ML-DSA-labelled signature with an RSA certificate', function () {
    const sig = new SignedXml({
      privateKey: asset('testIdpKey.pem'),
      signatureAlgorithm: 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65',
      canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    });
    registerAlgorithms(sig);
    sig.addReference({
      xpath: assertionXPath,
      transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'],
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    });
    sig.computeSignature(validXml);
    assert.throws(() => validateSignature(sig.getSignedXml(), asset('testIdpCert.crt'), null), {
      message: /^invalid signature: the signature value .* is incorrect$/,
    });
  });

  it('refuses a key type it cannot sign XML with', function () {
    assert.throws(() => sign(validXml, asset('ed25519Key.pem'), publicKey, assertionXPath), {
      message: "Unsupported signing key type 'ed25519'",
    });
  });

  it('refuses an EC key on another curve', function () {
    assert.throws(() => sign(validXml, asset('ecdsaSecp256k1Key.pem'), publicKey, assertionXPath), {
      message: "Unsupported signing key: EC curve 'secp256k1' is not one of P-256, P-384 or P-521",
    });
  });
});
