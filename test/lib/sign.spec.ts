import crypto from 'crypto';
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { sign } from '../../lib/sign';
import { validateSignature } from '../../lib/validateSignature';
import { stripCertHeaderAndFooter } from '../../lib/cert';
import { thumbprint } from '../../lib/utils';
import { registerAlgorithms, signDetached, signingAlgorithmFor, verifyDetached } from '../../lib/algorithms';
import { SignedXml } from 'xml-crypto';
import fs from 'fs';
import { HYBRID_FILTER_XPATH, signHybridResponse } from '../../lib/hybrid';
import { verifyRootSignature } from '../../lib/validateSignature';
import { parseFromString } from '../../lib/utils';
import {
  ASSERTION_XPATH,
  PROTOCOL_NS,
  RESPONSE_XPATH,
  buildAssertion,
  buildResponse,
} from '../helpers/fixtures';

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

  describe('verifyDetached', function () {
    const message = 'SAMLRequest=fZJNT8MwDIb%2FSpX7mjZb2RqtlYp2QBoS0sTB&RelayState=abc&SigAlg=x';
    const RSA_SHA1 = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
    const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
    const RSA_SHA384 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384';
    const ECDSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';
    const PSS_SHA256 = 'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1';
    const ML_DSA_65 = 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65';

    const cases = [
      { name: 'RSA', key: 'testIdpKey.pem', cert: 'testIdpCert.crt' },
      { name: 'RSA-PSS', key: 'rsaPssKey.pem', cert: 'rsaPssCert.crt' },
      { name: 'RSA-PSS on SHA-384', key: 'rsaPssSha384Key.pem', cert: 'rsaPssSha384Cert.crt' },
      { name: 'ECDSA P-256', key: 'ecdsaP256Key.pem', cert: 'ecdsaP256Cert.crt' },
      { name: 'ECDSA P-384', key: 'ecdsaP384Key.pem', cert: 'ecdsaP384Cert.crt' },
      { name: 'ECDSA P-521', key: 'ecdsaP521Key.pem', cert: 'ecdsaP521Cert.crt' },
      { name: 'ML-DSA-44', key: 'mldsa44Key.pem', cert: 'mldsa44Cert.crt' },
      { name: 'ML-DSA-65', key: 'mldsa65Key.pem', cert: 'mldsa65Cert.crt' },
      { name: 'ML-DSA-87', key: 'mldsa87Key.pem', cert: 'mldsa87Cert.crt' },
    ];

    for (const { name, key, cert } of cases) {
      it(`verifies what signDetached signs with ${name}, and nothing else`, function () {
        const { signatureAlgorithm, signature } = signDetached(message, asset(key));
        assert.strictEqual(verifyDetached(message, signature, signatureAlgorithm, asset(cert)), true);
        assert.strictEqual(
          verifyDetached(Buffer.from(message), signature, signatureAlgorithm, asset(cert)),
          true
        );
        assert.strictEqual(
          verifyDetached(message.replace('abc', 'abd'), signature, signatureAlgorithm, asset(cert)),
          false
        );
      });
    }

    it('takes the certificate as PEM, as bare base64, as a public key or as a KeyObject', function () {
      const { signatureAlgorithm, signature } = signDetached(message, asset('ecdsaP384Key.pem'));
      const cert = asset('ecdsaP384Cert.crt');
      const publicKey = crypto.createPublicKey(cert);
      for (const key of [
        cert,
        stripCertHeaderAndFooter(cert),
        stripCertHeaderAndFooter(cert).replace(/\s/g, ''),
        publicKey.export({ type: 'spki', format: 'pem' }) as string,
        publicKey,
      ]) {
        assert.strictEqual(verifyDetached(message, signature, signatureAlgorithm, key), true);
      }
    });

    it('verifies RSA-SHA384', function () {
      const signature = crypto
        .sign('sha384', Buffer.from(message), asset('testIdpKey.pem'))
        .toString('base64');
      assert.strictEqual(verifyDetached(message, signature, RSA_SHA384, asset('testIdpCert.crt')), true);
    });

    it('does not verify a signature made with another key type than its URI names', function () {
      const der = (key: string) => crypto.sign('sha256', Buffer.from(message), asset(key)).toString('base64');
      // Node.js picks the scheme from the key, so each of these verifies with crypto.verify alone.
      assert.strictEqual(
        verifyDetached(message, der('ecdsaP256Key.pem'), RSA_SHA256, asset('ecdsaP256Cert.crt')),
        false
      );
      assert.strictEqual(
        verifyDetached(message, der('rsaPssKey.pem'), RSA_SHA256, asset('rsaPssCert.crt')),
        false
      );
      assert.strictEqual(
        verifyDetached(message, der('testIdpKey.pem'), ECDSA_SHA256, asset('testIdpCert.crt')),
        false
      );
      const { signature } = signDetached(message, asset('mldsa65Key.pem'));
      assert.strictEqual(verifyDetached(message, signature, ML_DSA_65, asset('mldsa44Cert.crt')), false);
    });

    it('returns false for a malformed signature', function () {
      for (const [algorithm, cert] of [
        [RSA_SHA256, 'testIdpCert.crt'],
        [PSS_SHA256, 'rsaPssCert.crt'],
        [ECDSA_SHA256, 'ecdsaP256Cert.crt'],
        [ML_DSA_65, 'mldsa65Cert.crt'],
      ]) {
        for (const signature of ['', 'AAAA', '!!not base64!!']) {
          assert.strictEqual(verifyDetached(message, signature, algorithm, asset(cert)), false);
        }
      }
    });

    it('refuses RSA-SHA1 unless the allowlist names it', function () {
      const signature = crypto.sign('sha1', Buffer.from(message), asset('testIdpKey.pem')).toString('base64');
      assert.throws(() => verifyDetached(message, signature, RSA_SHA1, asset('testIdpCert.crt')), {
        message: `signature algorithm '${RSA_SHA1}' is not allowed`,
      });
      assert.strictEqual(
        verifyDetached(message, signature, RSA_SHA1, asset('testIdpCert.crt'), {
          allowedSignatureAlgorithms: [RSA_SHA1],
        }),
        true
      );
    });

    it('refuses an algorithm outside the allowlist', function () {
      const { signatureAlgorithm, signature } = signDetached(message, asset('ecdsaP256Key.pem'));
      assert.throws(
        () =>
          verifyDetached(message, signature, signatureAlgorithm, asset('ecdsaP256Cert.crt'), {
            allowedSignatureAlgorithms: [RSA_SHA256],
          }),
        { message: `signature algorithm '${signatureAlgorithm}' is not allowed` }
      );
      assert.throws(
        () =>
          verifyDetached(message, signature, signatureAlgorithm, asset('ecdsaP256Cert.crt'), {
            allowedSignatureAlgorithms: [],
          }),
        { message: `signature algorithm '${signatureAlgorithm}' is not allowed` }
      );
    });

    it('refuses an algorithm it does not implement, even when the allowlist names it', function () {
      for (const uri of [
        'http://www.w3.org/2000/09/xmldsig#hmac-sha1',
        'http://www.w3.org/2001/04/xmldsig-more#hmac-sha256',
        'urn:unknown',
        'constructor',
        '__proto__',
        'toString',
      ]) {
        assert.throws(
          () =>
            verifyDetached(message, 'AAAA', uri, asset('testIdpCert.crt'), {
              allowedSignatureAlgorithms: [uri],
            }),
          { message: `signature algorithm '${uri}' is not supported` }
        );
        assert.throws(() => verifyDetached(message, 'AAAA', uri, asset('testIdpCert.crt')), {
          message: `signature algorithm '${uri}' is not supported`,
        });
      }
    });

    it('verifies ML-DSA with the given context', function () {
      const context = Buffer.from('urn:example:saml-redirect');
      const signature = crypto
        .sign(null, Buffer.from(message), { key: crypto.createPrivateKey(asset('mldsa65Key.pem')), context })
        .toString('base64');
      const cert = asset('mldsa65Cert.crt');
      assert.strictEqual(
        verifyDetached(message, signature, ML_DSA_65, cert, { signatureContext: context }),
        true
      );
      assert.strictEqual(
        verifyDetached(message, signature, ML_DSA_65, cert, {
          signatureContext: 'urn:example:saml-redirect',
        }),
        true
      );
      assert.strictEqual(verifyDetached(message, signature, ML_DSA_65, cert), false);
      const { signature: empty } = signDetached(message, asset('mldsa65Key.pem'));
      assert.strictEqual(
        verifyDetached(message, empty, ML_DSA_65, cert, { signatureContext: context }),
        false
      );
      assert.throws(
        () => verifyDetached(message, empty, ML_DSA_65, cert, { signatureContext: Buffer.alloc(256) }),
        {
          message: 'signatureContext must be at most 255 octets',
        }
      );
    });

    it('throws for a key it cannot read', function () {
      assert.throws(() => verifyDetached(message, 'AAAA', RSA_SHA256, 'not a key'));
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

  describe('signatureContext', function () {
    const key = asset('mldsa65Key.pem');
    const cert = asset('mldsa65Cert.crt');
    const context = 'urn:example:saml';

    it('writes the context in a SignatureContext inside SignatureMethod and signs with it', function () {
      const signed = sign(validXml, key, cert, assertionXPath, { signatureContext: context });
      assert(
        signed.includes(
          '<SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65">' +
            '<dsig-more26:SignatureContext xmlns:dsig-more26="http://www.w3.org/2026/08/xmldsig-more#">' +
            Buffer.from(context).toString('base64') +
            '</dsig-more26:SignatureContext></SignatureMethod>'
        )
      );
      assert(validateSignature(signed, cert, null, { signatureContext: context }));
      assert(validateSignature(signed, cert, null, { signatureContext: Buffer.from(context) }));
      assert(validateSignature(signed, cert, null));
      assert.throws(() => validateSignature(signed, cert, null, { signatureContext: 'urn:example:other' }), {
        message: 'invalid signature: SignatureContext does not match the expected context',
      });
    });

    it('signs with the context, not only names it', function () {
      const signed = sign(validXml, key, cert, assertionXPath, { signatureContext: context });
      const emptied = signed.replace(
        /<dsig-more26:SignatureContext [^>]*>[^<]*<\/dsig-more26:SignatureContext>/,
        ''
      );
      assert.notStrictEqual(emptied, signed);
      assert.throws(() => validateSignature(emptied, cert, null), {
        message: /^invalid signature: the signature value .* is incorrect$/,
      });
    });

    it('writes no SignatureContext for the empty context', function () {
      const signed = sign(validXml, key, cert, assertionXPath, { signatureContext: '' });
      assert(!signed.includes('SignatureContext'));
      assert(validateSignature(signed, cert, null, { signatureContext: '' }));
    });

    it('refuses a context with a key whose algorithm takes none', function () {
      assert.throws(
        () => sign(validXml, signingKey, publicKey, assertionXPath, { signatureContext: context }),
        {
          message:
            "signatureContext is only allowed with ML-DSA, not 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'",
        }
      );
    });

    it('refuses a context longer than 255 octets', function () {
      assert.throws(
        () => sign(validXml, key, cert, assertionXPath, { signatureContext: Buffer.alloc(256) }),
        {
          message: 'signatureContext must be at most 255 octets',
        }
      );
    });

    it('signs detached data with the context', function () {
      const { signature } = signDetached('data', key, { signatureContext: context });
      const publicKey = crypto.createPublicKey(cert);
      assert(
        crypto.verify(
          null,
          Buffer.from('data'),
          { key: publicKey, context: Buffer.from(context) },
          Buffer.from(signature, 'base64')
        )
      );
      assert(!crypto.verify(null, Buffer.from('data'), publicKey, Buffer.from(signature, 'base64')));
      assert.throws(() => signDetached('data', signingKey, { signatureContext: context }), {
        message:
          "signatureContext is only allowed with ML-DSA, not 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'",
      });
    });
  });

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

  it('verifies RSA-SHA384 XML signatures, only with an RSA certificate', function () {
    const signedWith = (key: string) => {
      const sig = new SignedXml({
        privateKey: asset(key),
        signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
        canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
      });
      registerAlgorithms(sig);
      sig.addReference({
        xpath: assertionXPath,
        transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'],
        digestAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#sha384',
      });
      sig.computeSignature(validXml);
      return sig.getSignedXml();
    };
    assert(validateSignature(signedWith('testIdpKey.pem'), asset('testIdpCert.crt'), null));
    assert.throws(() => validateSignature(signedWith('ecdsaP384Key.pem'), asset('ecdsaP384Cert.crt'), null), {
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

describe('signHybridResponse', function () {
  const asset = (name: string) => fs.readFileSync(`./test/assets/certificates/${name}`).toString();
  const XMLDSIG = 'http://www.w3.org/2000/09/xmldsig#';
  const FILTER2 = 'http://www.w3.org/2002/06/xmldsig-filter2';
  const keys = (pqKey = 'mldsa65Key.pem', signatureContext?: string) => ({
    classical: { privateKey: signingKey, publicKey },
    postQuantum: { privateKey: asset(pqKey), publicKey: asset('mldsa65Cert.crt'), signatureContext },
  });
  const elements = (node: Node) =>
    Array.from(node.childNodes).filter((child): child is Element => child.nodeType === 1);

  it('puts the ML-DSA signature in samlp:Extensions and the classical one at the root', function () {
    const signed = signHybridResponse(buildResponse(buildAssertion()), keys());
    const root = parseFromString(signed)!.documentElement as unknown as Element;
    assert.deepStrictEqual(
      elements(root).map((e) => `${e.namespaceURI} ${e.localName}`),
      [
        'urn:oasis:names:tc:SAML:2.0:assertion Issuer',
        `${XMLDSIG} Signature`,
        `${PROTOCOL_NS} Extensions`,
        `${PROTOCOL_NS} Status`,
        'urn:oasis:names:tc:SAML:2.0:assertion Assertion',
      ]
    );
    const [pq, ...others] = elements(elements(root)[2]);
    assert.strictEqual(others.length, 0);
    assert.strictEqual(pq.namespaceURI, XMLDSIG);
    assert.strictEqual(pq.localName, 'Signature');

    const [signedInfo] = elements(pq);
    const [c14n, method, reference, ...more] = elements(signedInfo);
    assert.strictEqual(more.length, 0);
    assert.strictEqual(c14n.getAttribute('Algorithm'), 'http://www.w3.org/2001/10/xml-exc-c14n#');
    assert.strictEqual(method.getAttribute('Algorithm'), 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65');
    assert.strictEqual(reference.getAttribute('URI'), '#_response-1');
    const [transforms] = elements(reference);
    const list = elements(transforms);
    assert.deepStrictEqual(
      list.map((t) => t.getAttribute('Algorithm')),
      [
        'http://www.w3.org/2000/09/xmldsig#enveloped-signature',
        FILTER2,
        'http://www.w3.org/2001/10/xml-exc-c14n#',
      ]
    );
    const [xpath, ...extra] = elements(list[1]);
    assert.strictEqual(extra.length, 0);
    assert.strictEqual(xpath.namespaceURI, FILTER2);
    assert.strictEqual(xpath.localName, 'XPath');
    assert.strictEqual(xpath.getAttribute('Filter'), 'subtract');
    assert.strictEqual(xpath.textContent, HYBRID_FILTER_XPATH);
    assert(pq.getElementsByTagNameNS(XMLDSIG, 'X509Certificate')[0].textContent!.length > 0);
  });

  it('produces a Response whose classical signature verifies on its own', function () {
    const signed = signHybridResponse(buildResponse(buildAssertion()), keys());
    assert(verifyRootSignature(signed, publicKey, null)?.startsWith('<samlp:Response'));
  });

  it('reuses an existing samlp:Extensions', function () {
    const response = buildResponse(buildAssertion()).replace(
      '</saml:Issuer>',
      '</saml:Issuer><samlp:Extensions><x:Note xmlns:x="urn:x">kept</x:Note></samlp:Extensions>'
    );
    const signed = signHybridResponse(response, keys());
    const root = parseFromString(signed)!.documentElement as unknown as Element;
    const extensions = root.getElementsByTagNameNS(PROTOCOL_NS, 'Extensions');
    assert.strictEqual(extensions.length, 1);
    assert.deepStrictEqual(
      elements(extensions[0]).map((e) => e.localName),
      ['Note', 'Signature']
    );
  });

  it('writes the SignatureContext when one is given', function () {
    const signed = signHybridResponse(buildResponse(buildAssertion()), keys('mldsa65Key.pem', 'saml-hybrid'));
    const root = parseFromString(signed)!.documentElement as unknown as Element;
    const contexts = root.getElementsByTagNameNS(
      'http://www.w3.org/2026/08/xmldsig-more#',
      'SignatureContext'
    );
    assert.strictEqual(contexts.length, 1);
    assert.strictEqual(contexts[0].textContent, Buffer.from('saml-hybrid').toString('base64'));
  });

  it('refuses a post-quantum key that is not ML-DSA', function () {
    assert.throws(() => signHybridResponse(buildResponse(buildAssertion()), keys('ecdsaP256Key.pem')), {
      message: 'postQuantum.privateKey must be an ML-DSA key',
    });
  });

  it('refuses an ML-DSA key as the classical key', function () {
    assert.throws(
      () =>
        signHybridResponse(buildResponse(buildAssertion()), {
          ...keys(),
          classical: { privateKey: asset('mldsa44Key.pem'), publicKey: asset('mldsa44Cert.crt') },
        }),
      { message: 'classical.privateKey must not be an ML-DSA key' }
    );
  });

  it('keeps a carriage return in the signed Assertion as a character reference', function () {
    const assertion = buildAssertion({
      attributes:
        '<saml:AttributeStatement><saml:Attribute Name="note"><saml:AttributeValue>a&#xD;b</saml:AttributeValue>' +
        '</saml:Attribute></saml:AttributeStatement>',
    });
    const signedAssertion = sign(assertion, signingKey, publicKey, ASSERTION_XPATH);
    const signed = signHybridResponse(buildResponse(signedAssertion), keys());
    assert(signed.includes('a&#xD;b'));
    const verifier = new SignedXml({ publicCert: publicKey });
    const root = parseFromString(signed)!.documentElement as unknown as Element;
    const assertionSignature = root
      .getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'Assertion')[0]
      .getElementsByTagNameNS(XMLDSIG, 'Signature')[0];
    verifier.loadSignature(assertionSignature as unknown as Node);
    assert.strictEqual(verifier.checkSignature(signed), true);
  });

  it('refuses anything but a samlp:Response with an ID and an Issuer', function () {
    assert.throws(() => signHybridResponse(buildAssertion(), keys()), {
      message: 'signHybridResponse signs only a samlp:Response',
    });
    assert.throws(
      () => signHybridResponse(buildResponse(buildAssertion()).replace(' ID="_response-1"', ''), keys()),
      { message: 'The Response has no ID' }
    );
    assert.throws(
      () =>
        signHybridResponse(
          buildResponse(buildAssertion()).replace(/<saml:Issuer>[^<]*<\/saml:Issuer>/, ''),
          keys()
        ),
      { message: 'The Response has no Issuer' }
    );
  });

  it('refuses a Response that is already signed', function () {
    const signed = sign(buildResponse(buildAssertion()), signingKey, publicKey, RESPONSE_XPATH);
    assert.throws(() => signHybridResponse(signed, keys()), { message: 'The Response is already signed' });
    const hybrid = signHybridResponse(buildResponse(buildAssertion()), keys());
    const pqOnly = hybrid.replace(
      /<Signature xmlns="[^"]+"><SignedInfo>[\s\S]*?<\/Signature>(?=<samlp:Extensions)/,
      ''
    );
    assert.notStrictEqual(pqOnly, hybrid);
    assert.throws(() => signHybridResponse(pqOnly, keys()), {
      message: 'samlp:Extensions already holds a Signature',
    });
  });

  it('refuses a Response with more than one samlp:Extensions', function () {
    const response = buildResponse(buildAssertion()).replace(
      '</saml:Issuer>',
      '</saml:Issuer><samlp:Extensions/><samlp:Extensions/>'
    );
    assert.throws(() => signHybridResponse(response, keys()), {
      message: 'The Response has more than one samlp:Extensions',
    });
  });
});

describe('rsaDigest', function () {
  const asset = (name: string) => fs.readFileSync(`./test/assets/certificates/${name}`).toString();
  const assertionXPath = '/*[local-name(.)="Assertion"]';
  const message = 'SAMLRequest=fZJNT8MwDIb%2FSpX7mjZb2RqtlYp2QBoS0sTB&RelayState=abc&SigAlg=x';

  const cases = [
    {
      rsaDigest: 'sha256' as const,
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
      // The DER DigestInfo prefix of RFC 8017, section 9.2, note 1.
      digestInfo: '3031300d060960864801650304020105000420',
    },
    {
      rsaDigest: 'sha384' as const,
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
      digestAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#sha384',
      digestInfo: '3041300d060960864801650304020205000430',
    },
    {
      rsaDigest: 'sha512' as const,
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha512',
      digestInfo: '3051300d060960864801650304020305000440',
    },
  ];

  // Undo the RSA PKCS#1 v1.5 signature with the public key alone, without
  // xml-crypto or crypto.verify, and check that it holds the DigestInfo for
  // `hash` over `data`.
  const assertPkcs1Signature = (
    signature: string,
    data: string,
    cert: string,
    hash: string,
    prefix: string
  ) => {
    const publicKey = crypto.createPublicKey(cert);
    const bytes = Buffer.from(signature, 'base64');
    assert.strictEqual(bytes.length * 8, publicKey.asymmetricKeyDetails!.modulusLength);
    const recovered = crypto.publicDecrypt(
      { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
      bytes
    );
    assert.strictEqual(
      recovered.toString('hex'),
      prefix + crypto.createHash(hash).update(data).digest('hex')
    );
  };

  // The exclusive canonical form of this fixed document's SignedInfo, written
  // out by hand: the default namespace on SignedInfo and no empty-element tags.
  const canonicalSignedInfo = (signed: string) =>
    /<SignedInfo>.*<\/SignedInfo>/s
      .exec(signed)![0]
      .replace('<SignedInfo>', '<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">')
      .replace(/<(\w+)([^>]*?)\s*\/>/g, '<$1$2></$1>');

  it('defaults to RSA-SHA256, as before', function () {
    assert.deepStrictEqual(signingAlgorithmFor(signingKey), signingAlgorithmFor(signingKey, {}));
    assert.deepStrictEqual(signingAlgorithmFor(signingKey), {
      signatureAlgorithm: cases[0].signatureAlgorithm,
      digestAlgorithm: cases[0].digestAlgorithm,
    });
  });

  for (const { rsaDigest, signatureAlgorithm, digestAlgorithm, digestInfo } of cases) {
    describe(rsaDigest, function () {
      it('reports the matching signature and digest algorithms', function () {
        assert.deepStrictEqual(signingAlgorithmFor(signingKey, { rsaDigest }), {
          signatureAlgorithm,
          digestAlgorithm,
        });
      });

      it('signs XML with them, and the signature verifies', function () {
        const signed = sign(validXml, signingKey, publicKey, assertionXPath, { rsaDigest });
        assert(signed.includes(`<SignatureMethod Algorithm="${signatureAlgorithm}"/>`));
        assert(signed.includes(`<DigestMethod Algorithm="${digestAlgorithm}"/>`));
        assert(validateSignature(signed, publicKey, null));
        assert(
          validateSignature(signed, publicKey, null, {
            allowedSignatureAlgorithms: [signatureAlgorithm],
            allowedHashAlgorithms: [digestAlgorithm],
          })
        );
        assert.throws(() => validateSignature(signed.replace('>me<', '>you<'), publicKey, null), {
          message: 'invalid signature: the signature does not verify',
        });
      });

      it('signs XML the way an independent verifier expects', function () {
        const signed = sign(validXml, signingKey, publicKey, assertionXPath, { rsaDigest });
        // The canonical Assertion without the enveloped Signature, with the Id
        // xml-crypto adds for the Reference.
        const canonicalAssertion = validXml.replace('assertion">', 'assertion" Id="_0">');
        assert(signed.startsWith(canonicalAssertion.replace('</saml:Assertion>', '')));
        const digestValue = /<DigestValue>([^<]+)<\/DigestValue>/.exec(signed)![1];
        assert.strictEqual(
          digestValue,
          crypto.createHash(rsaDigest).update(canonicalAssertion).digest('base64')
        );
        const signatureValue = /<SignatureValue>([^<]+)<\/SignatureValue>/.exec(signed)![1];
        assertPkcs1Signature(signatureValue, canonicalSignedInfo(signed), publicKey, rsaDigest, digestInfo);
      });

      it('signs detached data with them, as a PEM or a KeyObject', function () {
        for (const key of [signingKey, crypto.createPrivateKey(signingKey)]) {
          const detached = signDetached(message, key, { rsaDigest });
          assert.strictEqual(detached.signatureAlgorithm, signatureAlgorithm);
          assert.strictEqual(
            verifyDetached(message, detached.signature, signatureAlgorithm, publicKey),
            true
          );
          assert.strictEqual(
            verifyDetached(message.replace('abc', 'abd'), detached.signature, signatureAlgorithm, publicKey),
            false
          );
          assertPkcs1Signature(detached.signature, message, publicKey, rsaDigest, digestInfo);
        }
      });

      it('signs the classical half of a hybrid Response with them', function () {
        const signed = signHybridResponse(buildResponse(buildAssertion()), {
          classical: { privateKey: signingKey, publicKey, rsaDigest },
          postQuantum: { privateKey: asset('mldsa65Key.pem'), publicKey: asset('mldsa65Cert.crt') },
        });
        const doc = parseFromString(signed) as unknown as Document;
        const root = Array.from(doc.documentElement.childNodes).find(
          (child): child is Element => child.nodeType === 1 && (child as Element).localName === 'Signature'
        )!;
        const method = root.getElementsByTagNameNS(
          'http://www.w3.org/2000/09/xmldsig#',
          'SignatureMethod'
        )[0];
        assert.strictEqual(method.getAttribute('Algorithm'), signatureAlgorithm);
        const digest = root.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'DigestMethod')[0];
        assert.strictEqual(digest.getAttribute('Algorithm'), digestAlgorithm);
        assert(verifyRootSignature(signed, publicKey, null));
      });
    });
  }

  for (const { name, file, type } of [
    { name: 'an RSA-PSS key', file: 'rsaPssKey.pem', type: 'rsa-pss' },
    { name: 'an EC key', file: 'ecdsaP384Key.pem', type: 'ec' },
    { name: 'an ML-DSA key', file: 'mldsa65Key.pem', type: 'ml-dsa-65' },
  ]) {
    it(`refuses sha384 and sha512 for ${name}`, function () {
      for (const rsaDigest of ['sha384', 'sha512'] as const) {
        const message = `rsaDigest '${rsaDigest}' needs an RSA key, not '${type}'`;
        assert.throws(() => signingAlgorithmFor(asset(file), { rsaDigest }), { message });
        assert.throws(() => sign(validXml, asset(file), publicKey, assertionXPath, { rsaDigest }), {
          message,
        });
        assert.throws(() => signDetached('data', asset(file), { rsaDigest }), { message });
      }
    });

    it(`ignores sha256 for ${name}`, function () {
      assert.deepStrictEqual(
        signingAlgorithmFor(asset(file), { rsaDigest: 'sha256' }),
        signingAlgorithmFor(asset(file))
      );
    });
  }

  it('refuses a digest it does not know', function () {
    for (const rsaDigest of ['sha1', 'SHA384', '']) {
      assert.throws(() => signingAlgorithmFor(signingKey, { rsaDigest: rsaDigest as 'sha256' }), {
        message: `rsaDigest must be one of sha256, sha384 or sha512, not '${rsaDigest}'`,
      });
    }
  });

  it('refuses sha384 for the classical key of a hybrid Response before signing anything', function () {
    assert.throws(
      () =>
        signHybridResponse(buildResponse(buildAssertion()), {
          classical: {
            privateKey: asset('ecdsaP256Key.pem'),
            publicKey: asset('ecdsaP256Cert.crt'),
            rsaDigest: 'sha384',
          },
          postQuantum: { privateKey: asset('mldsa65Key.pem'), publicKey: asset('mldsa65Cert.crt') },
        }),
      { message: "rsaDigest 'sha384' needs an RSA key, not 'ec'" }
    );
  });
});

describe('minRsaKeyBits', function () {
  const asset = (name: string) => fs.readFileSync(`./test/assets/certificates/${name}`).toString();
  const assertionXPath = '/*[local-name(.)="Assertion"]';

  it('refuses an RSA key shorter than the minimum', function () {
    const message = 'Unsupported signing key: RSA key is 2048 bits, under the minimum of 3072';
    assert.throws(() => signingAlgorithmFor(signingKey, { minRsaKeyBits: 3072 }), { message });
    assert.throws(() => sign(validXml, signingKey, publicKey, assertionXPath, { minRsaKeyBits: 3072 }), {
      message,
    });
    assert.throws(() => signDetached('data', signingKey, { minRsaKeyBits: 3072 }), { message });
    assert.throws(() => signingAlgorithmFor(signingKey, { rsaDigest: 'sha384', minRsaKeyBits: 3072 }), {
      message,
    });
  });

  it('refuses an RSA-PSS key shorter than the minimum', function () {
    assert.throws(() => signingAlgorithmFor(asset('rsaPssKey.pem'), { minRsaKeyBits: 3072 }), {
      message: 'Unsupported signing key: RSA-PSS key is 2048 bits, under the minimum of 3072',
    });
  });

  it('signs with an RSA key of at least the minimum, with the digest rsaDigest names', function () {
    const key = asset('rsa3072Key.pem');
    const cert = asset('rsa3072Cert.crt');
    const signed = sign(validXml, key, cert, assertionXPath, { rsaDigest: 'sha384', minRsaKeyBits: 3072 });
    assert(
      signed.includes('<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"/>')
    );
    assert(validateSignature(signed, cert, null));
    assert(signingAlgorithmFor(signingKey, { minRsaKeyBits: 2048 }));
  });

  it('does not apply to keys that are not RSA', function () {
    assert.deepStrictEqual(
      signingAlgorithmFor(asset('ecdsaP384Key.pem'), { minRsaKeyBits: 3072 }),
      signingAlgorithmFor(asset('ecdsaP384Key.pem'))
    );
  });

  it('refuses a minimum that is not a positive whole number', function () {
    for (const minRsaKeyBits of [0, -1, 2048.5, Number.NaN]) {
      assert.throws(() => signingAlgorithmFor(signingKey, { minRsaKeyBits }), {
        message: `minRsaKeyBits must be a positive whole number, not ${minRsaKeyBits}`,
      });
    }
  });
});
