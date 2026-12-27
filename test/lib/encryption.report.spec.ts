import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert';
import fs from 'fs';
import xmlenc from 'xml-encryption';
import { encryptionReporting, validate } from '../../lib/response';
import { sign } from '../../lib/sign';
import { decryptXml, encryptionReport } from '../../lib/decrypt';
import { verifyRootSignature, verifySignature } from '../../lib/validateSignature';
import {
  ACS,
  ASSERTION_XPATH,
  REQUEST_ID,
  RESPONSE_XPATH,
  SP,
  buildAssertion,
  buildResponse,
  encryptAssertion,
  signXml,
  testIdpCert,
  testIdpKey,
} from '../helpers/fixtures';

const AES128_CBC = 'http://www.w3.org/2001/04/xmlenc#aes128-cbc';
const RSA_OAEP_MGF1P = 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p';
const ASSERTION = /<saml:Assertion[\s\S]*<\/saml:Assertion>/;

const otherKey = fs.readFileSync('./test/assets/certificates/oneloginPrivateKey.pem').toString();
const otherCert = fs.readFileSync('./test/assets/certificates/oneloginPublicKey.crt').toString();

const options = (extra: Record<string, unknown> = {}) => ({
  privateKey: testIdpKey,
  publicKey: testIdpCert,
  audience: SP,
  inResponseTo: REQUEST_ID,
  recipient: ACS,
  reportEncryption: true,
  ...extra,
});

const signedAssertion = () => signXml(buildAssertion(), ASSERTION_XPATH).replace(/^<\?xml[^>]*>/, '');

const encrypted = (assertion: string) => encryptAssertion(assertion, AES128_CBC);

// The response is signed over the ciphertext.
const encryptThenSign = async (assertion: string, signer = (xml: string) => signXml(xml, RESPONSE_XPATH)) =>
  signer(buildResponse(await encrypted(assertion)));

// The response is signed over the plaintext assertion, which is encrypted afterwards.
const signThenEncrypt = async (assertion: string) => {
  const signed = signXml(buildResponse(assertion), RESPONSE_XPATH);
  return signed.replace(ASSERTION, await encrypted(signed.match(ASSERTION)![0]));
};

const XMLENC = 'http://www.w3.org/2001/04/xmlenc#';
const ENCRYPTED_KEY = /<e:EncryptedKey[\s\S]*<\/e:EncryptedKey>/;
const unusedKey = (id: string) =>
  `<e:EncryptedKey xmlns:e="${XMLENC}" Id="${id}"><e:EncryptionMethod Algorithm="urn:unused-algorithm"/>` +
  '<e:CipherData><e:CipherValue>AAAA</e:CipherValue></e:CipherData></e:EncryptedKey>';

// The encrypted assertion with an EncryptedKey xml-encryption does not use put first in it.
const withUnusedKeyFirst = (fragment: string) =>
  fragment.replace('<saml:EncryptedAssertion>', `<saml:EncryptedAssertion>${unusedKey('_unused')}`);

// The key moved out of KeyInfo to beside the EncryptedData, where a RetrievalMethod points to it,
// after an unused one.
const withRetrievedKey = (fragment: string) => {
  const key = fragment.match(ENCRYPTED_KEY)![0].replace('<e:EncryptedKey ', '<e:EncryptedKey Id="_used" ');
  return fragment
    .replace(ENCRYPTED_KEY, `<RetrievalMethod Type="${XMLENC}EncryptedKey" URI="#_used"/>`)
    .replace('<saml:EncryptedAssertion>', `<saml:EncryptedAssertion>${unusedKey('_unused')}`)
    .replace('</saml:EncryptedAssertion>', `${key}</saml:EncryptedAssertion>`);
};

const placement = async (xml: string) => (await validate(xml, options())).encryption?.signaturePlacement;

describe('validate reportEncryption', function () {
  it('reports the algorithms the response names', async function () {
    const profile = await validate(await encryptThenSign(buildAssertion()), options());
    assert.deepStrictEqual(profile.encryption, {
      dataAlgorithm: AES128_CBC,
      keyTransportAlgorithm: RSA_OAEP_MGF1P,
      signaturePlacement: 'response',
    });
  });

  it('reports the key the assertion was decrypted with, not the first one in it', async function () {
    const xml = signXml(buildResponse(withUnusedKeyFirst(await encrypted(buildAssertion()))), RESPONSE_XPATH);
    assert.match(xml, /urn:unused-algorithm/);
    assert.strictEqual((await validate(xml, options())).encryption?.keyTransportAlgorithm, RSA_OAEP_MGF1P);
  });

  it('nor a second one inside its KeyInfo', async function () {
    const fragment = (await encrypted(buildAssertion())).replace(
      '</e:EncryptedKey>',
      `</e:EncryptedKey>${unusedKey('_unused')}`
    );
    const xml = signXml(buildResponse(fragment), RESPONSE_XPATH);
    assert.strictEqual((await validate(xml, options())).encryption?.keyTransportAlgorithm, RSA_OAEP_MGF1P);
  });

  it('follows a RetrievalMethod to the key it names', async function () {
    const xml = signXml(buildResponse(withRetrievedKey(await encrypted(buildAssertion()))), RESPONSE_XPATH);
    assert.match(xml, /<RetrievalMethod/);
    assert.deepStrictEqual((await validate(xml, options())).encryption, {
      dataAlgorithm: AES128_CBC,
      keyTransportAlgorithm: RSA_OAEP_MGF1P,
      signaturePlacement: 'response',
    });
  });

  it('a response signed over the ciphertext is "response"', async function () {
    assert.strictEqual(await placement(await encryptThenSign(buildAssertion())), 'response');
  });

  it('so it is with the assertion inside signed too', async function () {
    assert.strictEqual(await placement(await encryptThenSign(signedAssertion())), 'response');
  });

  it('a response signed before its assertion was encrypted is "assertion_only"', async function () {
    assert.strictEqual(await placement(await signThenEncrypt(buildAssertion())), 'assertion_only');
  });

  it('so it is with the assertion inside signed too', async function () {
    assert.strictEqual(await placement(await signThenEncrypt(signedAssertion())), 'assertion_only');
  });

  it('a signed assertion in an unsigned response is "assertion_only"', async function () {
    assert.strictEqual(await placement(buildResponse(await encrypted(signedAssertion()))), 'assertion_only');
  });

  it('a response signature by an untrusted key is "assertion_only"', async function () {
    const xml = await encryptThenSign(signedAssertion(), (xml) =>
      sign(xml, otherKey, otherCert, RESPONSE_XPATH)
    );
    assert.strictEqual(await placement(xml), 'assertion_only');
  });

  it('a comment shaped like a response signature is "assertion_only"', async function () {
    const xml = buildResponse(await encrypted(signedAssertion())).replace(
      '</saml:Issuer>',
      '</saml:Issuer><!--<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>' +
        '<ds:Reference URI="#_response-1"/></ds:SignedInfo></ds:Signature>-->'
    );
    assert.strictEqual(await placement(xml), 'assertion_only');
  });

  it('describes the assertion that validated: one from a signed nested response', async function () {
    const nested = signXml(
      buildResponse(
        await encryptAssertion(
          buildAssertion({ id: '_nested' }),
          'http://www.w3.org/2009/xmlenc11#aes256-gcm'
        )
      ).replace('ID="_response-1"', 'ID="_response-nested"'),
      RESPONSE_XPATH
    ).replace(/^<\?xml[^>]*>/, '');
    const outer = buildResponse(await encrypted(buildAssertion({ id: '_outer' })));
    const profile = await validate(
      outer.replace('</samlp:Response>', `${nested}</samlp:Response>`),
      options()
    );
    assert.strictEqual(profile.assertionId, '_nested');
    assert.deepStrictEqual(profile.encryption, {
      dataAlgorithm: 'http://www.w3.org/2009/xmlenc11#aes256-gcm',
      keyTransportAlgorithm: RSA_OAEP_MGF1P,
      signaturePlacement: 'response',
    });
  });

  it('is not reported when the assertion that validated was in plaintext beside an encrypted one', async function () {
    const both = buildResponse(
      signXml(buildAssertion({ id: '_plain' }), ASSERTION_XPATH).replace(/^<\?xml[^>]*>/, '') +
        (await encrypted(buildAssertion({ id: '_encrypted' })))
    );
    for (const xml of [both, signXml(both, RESPONSE_XPATH)]) {
      const profile = await validate(xml, options());
      assert.strictEqual(profile.assertionId, '_plain');
      assert.strictEqual(profile.encryption, undefined);
    }
  });

  it('nor when the response signature covers both and only signed ciphertext is decrypted', async function () {
    const both = buildResponse(
      signXml(buildAssertion({ id: '_plain' }), ASSERTION_XPATH).replace(/^<\?xml[^>]*>/, '') +
        (await encrypted(buildAssertion({ id: '_encrypted' })))
    );
    const profile = await validate(signXml(both, RESPONSE_XPATH), options({ decryptSignedOnly: true }));
    assert.strictEqual(profile.assertionId, '_plain');
    assert.strictEqual(profile.encryption, undefined);
  });

  it('reads the plaintext assertion of a signed response, though only the encrypted one is signed', async function () {
    const both = signXml(
      buildResponse(
        buildAssertion({ id: '_plain' }) +
          (await encrypted(
            signXml(buildAssertion({ id: '_encrypted' }), ASSERTION_XPATH).replace(/^<\?xml[^>]*>/, '')
          ))
      ),
      RESPONSE_XPATH
    );
    for (const extra of [{}, { decryptSignedOnly: true }]) {
      const profile = await validate(both, options(extra));
      assert.strictEqual(profile.assertionId, '_plain');
      assert.strictEqual(profile.encryption, undefined);
    }
  });

  for (const [name, lead] of [
    ['white space', '\n'],
    ['a comment', '<!--lead-->'],
  ]) {
    it(`nor when ${name} comes before the encrypted one's root element`, async function () {
      const both = buildResponse(
        signXml(buildAssertion({ id: '_plain' }), ASSERTION_XPATH).replace(/^<\?xml[^>]*>/, '') +
          (await encrypted(lead + buildAssertion({ id: '_encrypted' })))
      );
      for (const extra of [{}, { decryptSignedOnly: true }]) {
        const profile = await validate(signXml(both, RESPONSE_XPATH), options(extra));
        assert.strictEqual(profile.assertionId, '_plain');
        assert.strictEqual(profile.encryption, undefined);
      }
    });

    it(`reads an encrypted assertion with ${name} before its root element`, async function () {
      const xml = await encryptThenSign(lead + buildAssertion());
      assert.strictEqual((await validate(xml, options())).assertionId, '_assertion-1');
    });
  }

  it('rejects an encrypted assertion that does not hold an assertion', async function () {
    const xml = await encryptThenSign('<saml:Advice xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>');
    await assert.rejects(validate(xml, options()), { message: 'Undefined Encryption Assertion.' });
  });

  it("verifyRootSignature checks the root element's signature, whichever other one comes first", function () {
    const xml = signXml(buildResponse(signedAssertion()), RESPONSE_XPATH);
    assert.match(verifySignature(xml, testIdpCert, undefined)!, /^<saml:Assertion/);
    assert.match(verifyRootSignature(xml, testIdpCert, undefined)!, /^<samlp:Response/);
    assert.throws(
      () => verifyRootSignature(buildResponse(signedAssertion()), testIdpCert, undefined),
      /no Signature/
    );
  });

  it('handles an element with more children than a function call takes arguments', async function () {
    const wide = `<samlp:Extensions>${'<x/>'.repeat(130_000)}</samlp:Extensions>`;
    const xml = buildResponse(await encrypted(buildAssertion())).replace(
      '<samlp:Status>',
      `${wide}<samlp:Status>`
    );
    const { encrypted: report } = decryptXml(xml, { privateKey: testIdpKey, reportEncryption: true });
    assert.deepStrictEqual(report, {
      dataAlgorithm: AES128_CBC,
      keyTransportAlgorithm: RSA_OAEP_MGF1P,
      responseId: '_response-1',
      responseSigned: false,
      assertionCount: 1,
    });
  });

  describe('a report that fails to be produced is left out', function () {
    const failing = () => {
      throw new Error('report failed');
    };

    const assertValidatesWithoutReport = async (xml: string) => {
      const profile = await validate(xml, options());
      assert.strictEqual(profile.assertionId, '_assertion-1');
      assert.strictEqual(profile.encryption, undefined);
    };

    it('when the encrypted assertion cannot be described', async function (t: TestContext) {
      const xml = buildResponse(await encrypted(signedAssertion()));
      t.mock.method(encryptionReport, 'describe', failing);
      const decrypted = decryptXml(xml, { privateKey: testIdpKey, reportEncryption: true });
      assert.strictEqual(decrypted.decrypted, true);
      assert.strictEqual(decrypted.encrypted, undefined);
      await assertValidatesWithoutReport(xml);
    });

    it('when the assertions cannot be counted', async function (t: TestContext) {
      const xml = buildResponse(await encrypted(signedAssertion()));
      t.mock.method(encryptionReport, 'countAssertions', failing);
      const decrypted = decryptXml(xml, { privateKey: testIdpKey, reportEncryption: true });
      assert.strictEqual(decrypted.decrypted, true);
      assert.strictEqual(decrypted.encrypted, undefined);
      await assertValidatesWithoutReport(xml);
    });

    it('when the report cannot be put together', async function (t: TestContext) {
      t.mock.method(encryptionReporting, 'report', failing);
      await assertValidatesWithoutReport(await encryptThenSign(signedAssertion()));
    });
  });

  it('is not reported unless asked for', async function () {
    const profile = await validate(
      await encryptThenSign(buildAssertion()),
      options({ reportEncryption: undefined })
    );
    assert.strictEqual(profile.encryption, undefined);
  });

  it('is not reported for an assertion that was not encrypted', async function () {
    const profile = await validate(signXml(buildResponse(buildAssertion()), RESPONSE_XPATH), options());
    assert.strictEqual(profile.encryption, undefined);
  });

  it('does not change which responses validate', async function () {
    const xml = (await encryptThenSign(buildAssertion())).replace(/(<saml:Issuer>)/, '$1x');
    await assert.rejects(validate(xml, options()));
    await assert.rejects(validate(xml, options({ reportEncryption: undefined })));
  });
});

describe('validate a signed response nested in an unsigned one', function () {
  const REQUESTER = 'urn:oasis:names:tc:SAML:2.0:status:Requester';

  it('stops on the status of the signed response, before the replay validator', async function () {
    const nested = signXml(
      buildResponse(buildAssertion({ id: '_nested' }), REQUESTER).replace(
        'ID="_response-1"',
        'ID="_response-nested"'
      ),
      RESPONSE_XPATH
    ).replace(/^<\?xml[^>]*>/, '');
    const xml = buildResponse('').replace('</samlp:Response>', `${nested}</samlp:Response>`);
    let replayChecks = 0;
    const assertionReplayValidator = () => {
      replayChecks++;
      return false;
    };
    for (const extra of [{}, { decryptSignedOnly: true }]) {
      await assert.rejects(validate(xml, options({ assertionReplayValidator, ...extra })), {
        name: 'SAMLStatusError',
      });
    }
    assert.strictEqual(replayChecks, 0);
  });
});

describe('validate without decryptSignedOnly', function () {
  it('decrypts a response signed over the ciphertext once, as its signature covers it', async function (t) {
    const decrypts = t.mock.method(xmlenc, 'decrypt');
    const profile = await validate(await encryptThenSign(buildAssertion()), options());
    assert.strictEqual(profile.assertionId, '_assertion-1');
    assert.strictEqual(profile.encryption?.signaturePlacement, 'response');
    assert.strictEqual(decrypts.mock.callCount(), 1);
  });
});

describe('validate decryptSignedOnly', function () {
  const signedOnly = (extra: Record<string, unknown> = {}) => options({ decryptSignedOnly: true, ...extra });
  const unsigned = { message: 'Invalid assertion signature.' };
  // Decrypting with this key fails, so a rejection for the signature shows nothing was decrypted.
  const withoutTheKey = signedOnly({ privateKey: otherKey });

  it('validates a response signed over the ciphertext', async function () {
    const profile = await validate(await encryptThenSign(buildAssertion()), signedOnly());
    assert.strictEqual(profile.assertionId, '_assertion-1');
    assert.strictEqual(profile.encryption?.signaturePlacement, 'response');
  });

  it('validates one whose assertion is signed too', async function () {
    const profile = await validate(await encryptThenSign(signedAssertion()), signedOnly());
    assert.strictEqual(profile.assertionId, '_assertion-1');
  });

  it('rejects a response signed before its assertion was encrypted, without decrypting', async function () {
    const xml = await signThenEncrypt(buildAssertion());
    await assert.rejects(validate(xml, withoutTheKey), unsigned);
    assert.strictEqual((await validate(xml, options())).assertionId, '_assertion-1');
  });

  it('rejects a signed assertion in an unsigned response, without decrypting', async function () {
    const xml = buildResponse(await encrypted(signedAssertion()));
    await assert.rejects(validate(xml, withoutTheKey), unsigned);
    assert.strictEqual((await validate(xml, options())).assertionId, '_assertion-1');
  });

  it('rejects a response signature by an untrusted key, without decrypting', async function () {
    const xml = await encryptThenSign(signedAssertion(), (xml) =>
      sign(xml, otherKey, otherCert, RESPONSE_XPATH)
    );
    await assert.rejects(validate(xml, withoutTheKey), unsigned);
    assert.strictEqual((await validate(xml, options())).assertionId, '_assertion-1');
  });

  it('rejects a ciphertext changed after the response was signed, without decrypting', async function () {
    const xml = (await encryptThenSign(buildAssertion())).replace(
      /(<e:CipherValue>)(.)/g,
      (_, tag, first) => `${tag}${first === 'A' ? 'B' : 'A'}`
    );
    await assert.rejects(validate(xml, withoutTheKey), unsigned);
  });

  const nestedIn = (outerInner: string, nested: string) =>
    buildResponse(outerInner).replace(
      '</samlp:Response>',
      `${nested.replace(/^<\?xml[^>]*>/, '').replace('ID="_response-1"', 'ID="_response-nested"')}</samlp:Response>`
    );
  const signNested = (response: string) =>
    signXml(response.replace('ID="_response-1"', 'ID="_response-nested"'), RESPONSE_XPATH);

  it('rejects a signed response nested in an unsigned one, without decrypting', async function () {
    const nested = signNested(buildResponse(await encrypted(buildAssertion({ id: '_nested' }))));
    for (const outerInner of ['', await encrypted(buildAssertion({ id: '_outer' }))]) {
      const xml = nestedIn(outerInner, nested);
      await assert.rejects(validate(xml, withoutTheKey), unsigned);
    }
    assert.strictEqual((await validate(nestedIn('', nested), options())).assertionId, '_nested');
  });

  it('leaves a response without an encrypted assertion as it is', async function () {
    const profile = await validate(buildResponse(signedAssertion()), signedOnly());
    assert.strictEqual(profile.assertionId, '_assertion-1');
  });
});
