import { describe, it, before } from 'node:test';
import assert from 'node:assert';
import {
  parseIssuer,
  validate,
  createSAMLResponse,
  WrapError,
  SAMLStatusError,
  MAX_STATUS_CODES,
  MAX_STATUS_MESSAGE_LENGTH,
} from '../../lib/response';
import type { ValidateOptions } from '../../lib/typings';
import { doctypeNotAllowedError } from '../../lib/utils';
import saml20 from '../../lib/saml20';
import fs from 'fs';
import { SignedXml } from 'xml-crypto';
import { sign } from '../../lib/sign';
import {
  FILTER2_NS,
  HYBRID_FILTER_XPATH,
  RootSignaturesFilter,
  signHybridResponse,
  verifyPostQuantumSignature,
} from '../../lib/hybrid';
import { registerAlgorithms, signingAlgorithmFor } from '../../lib/algorithms';
import { PubKeyInfo } from '../../lib/cert';
import {
  ACS,
  ASSERTION_NS,
  ASSERTION_XPATH,
  IDP,
  PROTOCOL_NS,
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

const rawResponse = fs.readFileSync('./test/assets/saml20.validResponseSignedMessage.xml').toString();
const rawResponseAuthnFailed = fs
  .readFileSync('./test/assets/saml20.validResponseSignedMessageInvalidStatusCode.xml')
  .toString();
const validateOpts = {
  thumbprint: 'e606eced42fa3abd0c5693456384f5931b174707',
  audience: 'http://sp.example.com/demo1/metadata.php',
  inResponseTo: 'ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685',
};
const errorResponse = fs.readFileSync('./test/assets/saml20.errorResponse.xml').toString();
const validResponse = fs.readFileSync('./test/assets/saml20.validResponse.xml').toString();
const certificate =
  'MIICDzCCAXygAwIBAgIQVWXAvbbQyI5BcFe0ssmeKTAJBgUrDgMCHQUAMB8xHTAbBgNVBAMTFGlkZW50aXR5LmtpZG96ZW4uY29tMB4XDTEyMDcwNTE4NTEzNFoXDTM5MTIzMTIzNTk1OVowHzEdMBsGA1UEAxMUaWRlbnRpdHkua2lkb3plbi5jb20wgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAJ1GPvzmIZ5OO5by9Qn2fsSuLIJWHfewRzgxcZ6SykzmjD4H1aGOtjUg5EFgQ/HWxa16oJ+afWa0dyeXAiLl5gas71FzgzeODL1STIuyLXFVLQvIJX/HTQU+qcMBlwsscdvVaJSYQsI3OC8Ny5GZvt1Jj2G9TzMTg2hLk5OfO1zxAgMBAAGjVDBSMFAGA1UdAQRJMEeAEDSvlNc0zNIzPd7NykB3GAWhITAfMR0wGwYDVQQDExRpZGVudGl0eS5raWRvemVuLmNvbYIQVWXAvbbQyI5BcFe0ssmeKTAJBgUrDgMCHQUAA4GBAIMmDNzL+Kl5omgxKRTgNWMSZAaMLgAo2GVnZyQ26mc3v+sNHRUJYJzdYOpU6l/P2d9YnijDz7VKfOQzsPu5lHK5s0NiKPaSb07wJBWCNe3iwuUNZg2xg/szhiNSWdq93vKJG1mmeiJSuMlMafJVqxC6K5atypwNNBKbpJEj4w5+';
const inResponseTo = 'ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685';
const issuerName = 'https://identity.kidozen.com/';
const audience = 'http://demoscope.com';
const suffixAudience = 'http://demoscope';
const validToken = fs.readFileSync('./test/assets/saml20.validToken.xml').toString();
const invalidToken = fs.readFileSync('./test/assets/saml20.invalidToken.xml').toString();
const invalidWrappedToken = fs.readFileSync('./test/assets/saml20.invalidWrappedToken.xml').toString();

const testIdpPublicKey = fs.readFileSync('./test/assets/certificates/testIdpCert.crt').toString();
const testIdpPrivateKey = fs.readFileSync('./test/assets/certificates/testIdpKey.pem').toString();

describe('response.ts', function () {
  it('rejects a response with an unsuccessful StatusCode', async function () {
    await assert.rejects(validate(rawResponseAuthnFailed, validateOpts), {
      message: 'Invalid Status Code (AuthnFailed).',
    });
  });

  it('rejects a response that is not XML', async function () {
    await assert.rejects(validate('rawResponse', validateOpts), { message: 'missing root element' });
  });

  // See https://github.com/ory/polis/issues/4071.
  it('rejects a response with a DTD', async function () {
    const dtdResponse =
      '<?xml version="1.0"?>\n' +
      '<!DOCTYPE foo [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]>\n' +
      '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&x;</samlp:Response>';
    await assert.rejects(validate(dtdResponse, validateOpts), doctypeNotAllowedError);
  });

  // Rejecting the DTD must not leave a detached async continuation that
  // dereferences undefined and crashes the process. See ory/polis#4071.
  it('should not emit an unhandled rejection when validate() rejects a DTD', async function () {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    try {
      await assert.rejects(
        validate('<!DOCTYPE foo [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]><root>ok</root>', validateOpts)
      );
      // Let any detached continuation settle before asserting.
      await new Promise((resolve) => setImmediate(resolve));
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepStrictEqual(unhandled, [], 'no detached unhandled rejection');
    } finally {
      process.removeListener('unhandledRejection', onUnhandled);
    }
  });

  it('rejects an error response that has no assertion', async function () {
    await assert.rejects(validate(errorResponse, { audience: SP, publicKey: testIdpCert }), {
      message: 'Invalid Status Code (AuthnFailed).',
    });
  });

  it('validate ok', async function () {
    const response = await validate(rawResponse, { ...validateOpts, bypassExpiration: true });
    assert.strictEqual(response.audience, 'http://sp.example.com/demo1/metadata.php');
    assert.strictEqual(
      response.claims['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier'],
      '_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7'
    );
    assert.strictEqual(response.issuer, 'http://idp.example.com/metadata.php');
  });

  it('validate raw response with invalid StatusCode', async function () {
    await assert.rejects(validate(rawResponseAuthnFailed, validateOpts), {
      message: 'Invalid Status Code (AuthnFailed).',
    });
  });

  describe('a non-Success status', function () {
    const withStatus = (status: string) =>
      buildResponse(signXml(buildAssertion(), ASSERTION_XPATH)).replace(
        /<samlp:Status>.*<\/samlp:Status>/,
        `<samlp:Status>${status}</samlp:Status>`
      );
    const responder = 'urn:oasis:names:tc:SAML:2.0:status:Responder';
    const invalidNameIDPolicy = 'urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy';
    const nested =
      `<samlp:StatusCode Value="${responder}">` +
      `<samlp:StatusCode Value="${invalidNameIDPolicy}"/>` +
      '</samlp:StatusCode>';
    const options = { publicKey: testIdpCert, audience: SP, inResponseTo: REQUEST_ID, recipient: ACS };

    const rejection = async (response: string) => {
      const err = await validate(response, options).then(
        () => assert.fail('validate accepted a non-Success status'),
        (err: unknown) => err
      );
      assert.ok(err instanceof SAMLStatusError);
      return err;
    };

    it('reports every status code and the status message', async function () {
      const err = await rejection(
        withStatus(`${nested}<samlp:StatusMessage>No NameID for this user</samlp:StatusMessage>`)
      );

      assert.strictEqual(err.message, 'Invalid Status Code (Responder).');
      assert.deepStrictEqual(err.statusCodes, [responder, invalidNameIDPolicy]);
      assert.strictEqual(err.statusMessage, 'No NameID for this user');
    });

    it('reports them alike when the response is read through xmlToJs', async function () {
      const err = await rejection(
        withStatus(`${nested}<samlp:StatusMessage>No NameID&#xD; for this user</samlp:StatusMessage>`)
      );

      assert.deepStrictEqual(err.statusCodes, [responder, invalidNameIDPolicy]);
      assert.strictEqual(err.statusMessage, 'No NameID for this user');
    });

    it('reports a lone top-level status code without a message', async function () {
      const err = await rejection(withStatus(`<samlp:StatusCode Value="${responder}"/>`));

      assert.deepStrictEqual(err.statusCodes, [responder]);
      assert.strictEqual(err.statusMessage, undefined);
    });

    it('bounds what it reports', async function () {
      const deep = `<samlp:StatusCode Value="${responder}">`.repeat(20) + '</samlp:StatusCode>'.repeat(20);
      const err = await rejection(
        withStatus(`${deep}<samlp:StatusMessage>${'x'.repeat(10_000)}</samlp:StatusMessage>`)
      );

      assert.strictEqual(err.statusCodes.length, MAX_STATUS_CODES);
      assert.ok(err.statusMessage!.length <= MAX_STATUS_MESSAGE_LENGTH);
    });
  });

  it('validate stops at a non-Success StatusCode before running the replay validator', async function () {
    const samlResponse = await createSAMLResponse({
      audience: 'http://sp.example.com/demo1/metadata.php',
      issuer: 'http://idp.example.com/metadata.php',
      acsUrl: 'http://sp.example.com/demo1/index.php?acs',
      claims: { email: 'jackson@example.com', raw: {} },
      requestId: inResponseTo,
      privateKey: testIdpPrivateKey,
      publicKey: testIdpPublicKey,
    });
    // The assertion keeps its valid signature (it is verified first); only the
    // Response status changes.
    const failedResponse = samlResponse.replace(
      'urn:oasis:names:tc:SAML:2.0:status:Success',
      'urn:oasis:names:tc:SAML:2.0:status:Responder'
    );
    assert.notStrictEqual(failedResponse, samlResponse);

    let replayValidatorCalls = 0;
    await assert.rejects(
      validate(failedResponse, {
        publicKey: testIdpPublicKey,
        audience: 'http://sp.example.com/demo1/metadata.php',
        assertionReplayValidator: () => {
          replayValidatorCalls++;
          return false;
        },
      }),
      { message: 'Invalid Status Code (Responder).' }
    );
    // Before the fix, validation kept running after the rejection and reached the
    // replay validator a few event-loop turns later; give it time to do so.
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.strictEqual(replayValidatorCalls, 0);
  });

  it('validate raw response not ok', async function () {
    try {
      await validate('rawResponse', validateOpts);
    } catch (error) {
      const result = (error as Error).message;
      assert.strictEqual(result, 'missing root element');
    }
  });

  it('Should fail which has no assertion', async function () {
    try {
      await validate(validResponse, {
        audience: validateOpts.audience,
        publicKey: certificate,
        bypassExpiration: true,
        inResponseTo: inResponseTo,
      });
    } catch (error) {
      const result = (error as Error).message;
      assert.strictEqual(result, 'Invalid assertion.');
    }
  });

  it('Should fail which has no publicKey or thumbprint', async function () {
    try {
      await validate(validResponse, {
        audience: validateOpts.audience,
        publicKey: undefined,
        bypassExpiration: true,
        inResponseTo: inResponseTo,
      });
    } catch (error) {
      const result = (error as Error).message;
      assert.strictEqual(result, 'publicKey or thumbprint are options required.');
    }
  });
  it('rejects a response that is not XML', async function () {
    await assert.rejects(
      validate('invalid-assertion', {
        audience,
        publicKey: certificate,
        bypassExpiration: true,
        inResponseTo: inResponseTo,
      }),
      { message: 'missing root element' }
    );
  });

  it('Should validate saml 2.0 token using certificate', async function () {
    const response = await validate(validToken, { audience, publicKey: certificate, bypassExpiration: true });
    assert.strictEqual(response.issuer, issuerName);
    assert.strictEqual(
      response.claims['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress'],
      'demo@kidozen.com'
    );
  });

  it('Should validate saml 2.0 token and check audience', async function () {
    const response = await validate(validToken, {
      publicKey: certificate,
      audience: audience,
      bypassExpiration: true,
    });
    assert.strictEqual(response.audience, audience);
  });

  it('Should reject saml 2.0 token when the expected audience is only a prefix', async function () {
    await assert.rejects(
      validate(validToken, { publicKey: certificate, audience: suffixAudience, bypassExpiration: true }),
      { message: 'Invalid audience.' }
    );
  });

  it('Should fail with invalid audience', async function () {
    try {
      await validate(validToken, {
        publicKey: certificate,
        audience: 'http://any-other-audience.com/',
        bypassExpiration: true,
      });
    } catch (error) {
      const result = (error as Error).message;
      assert.strictEqual(result, 'Invalid audience.');
    }
  });
  it('Should fail with invalid signature', async function () {
    try {
      await validate(invalidToken, { audience, publicKey: certificate, bypassExpiration: true });
    } catch (error) {
      const result = (error as Error).message;
      assert.strictEqual(result, 'Invalid assertion signature.');
    }
  });

  it('Should fail with missing root element', async function () {
    try {
      await validate('invalid-assertion', { audience, publicKey: certificate, bypassExpiration: true });
    } catch (error) {
      const result = (error as Error).message;
      assert.strictEqual(result, 'missing root element');
    }
  });

  it('Should fail with invalid assertion and possible assertion wrapping', async function () {
    try {
      await validate(invalidWrappedToken, { audience, publicKey: certificate, bypassExpiration: true });
    } catch (error) {
      const result = (error as Error).message;
      assert.strictEqual(result, 'Invalid assertion. Possible assertion wrapping.');
    }
  });

  it('Should fail with expired assertion', async function () {
    try {
      await validate(validToken, { audience, publicKey: certificate });
    } catch (error) {
      const result = (error as Error).message;
      assert.strictEqual(result, 'Assertion is expired.');
    }
  });

  it('parseIssuer response ok', async function () {
    const issuer = await parseIssuer(validResponse);
    assert.strictEqual(issuer, 'http://idp.example.com/metadata.php');
  });

  it('parseIssuer not ok', async function () {
    try {
      await parseIssuer('rawResponse');
    } catch (error) {
      assert.strictEqual((error as Error).message, 'missing root element');
    }
  });

  it('maps a persistent NameID attribute value to the nameidentifier claim', async function () {
    const response = signXml(
      buildResponse(
        buildAssertion({
          attributes:
            '<saml:AttributeStatement><saml:Attribute Name="urn:oid:abcd.3"><saml:AttributeValue>' +
            '<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">permanent-id</saml:NameID>' +
            '</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>',
        })
      ),
      RESPONSE_XPATH
    );
    const profile = await validate(response, { audience: SP, publicKey: testIdpCert });
    assert.strictEqual(
      profile.claims['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier'],
      'permanent-id'
    );
  });

  it('Should create a SAML response', async function () {
    const json = {
      audience: 'http://sp.example.com/demo1/metadata.php',
      issuer: 'http://idp.example.com/metadata.php',
      acsUrl: 'http://sp.example.com/demo1/index.php?acs',
      claims: {
        raw: {
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier':
            '_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress': 'jackson@example.com',
          groups: ['admin,owner', 'user'],
        },
      },
      requestId: 'ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685',
      privateKey: testIdpPrivateKey,
      publicKey: testIdpPublicKey,
    };

    const response = await createSAMLResponse(json);

    const parsed = await validate(response, { audience: json.audience, publicKey: testIdpPublicKey });

    assert.strictEqual(parsed.issuer, json.issuer);
    assert.strictEqual(parsed.audience, json.audience);
    assert.strictEqual(parsed.sessionIndex, json.requestId);
    assert.deepStrictEqual(parsed.claims, json.claims.raw);
  });

  it('Should create a SAML response, flattenArray=true', async function () {
    const json = {
      audience: 'http://sp.example.com/demo1/metadata.php',
      issuer: 'http://idp.example.com/metadata.php',
      acsUrl: 'http://sp.example.com/demo1/index.php?acs',
      claims: {
        raw: {
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier':
            '_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress': 'jackson@example.com',
          groups: ['admin,owner', 'user'],
        },
      },
      requestId: 'ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685',
      privateKey: testIdpPrivateKey,
      publicKey: testIdpPublicKey,
      flattenArray: true,
    };

    const response = await createSAMLResponse(json);

    const parsed = await validate(response, { audience: json.audience, publicKey: testIdpPublicKey });

    assert.strictEqual(parsed.issuer, json.issuer);
    assert.strictEqual(parsed.audience, json.audience);
    assert.strictEqual(parsed.sessionIndex, json.requestId);
    assert.deepStrictEqual(parsed.claims, { ...json.claims.raw, groups: 'admin%2Cowner,user' });
  });

  it('Should create a SAML response with the given SessionIndex', async function () {
    const json = {
      audience: 'http://sp.example.com/demo1/metadata.php',
      issuer: 'http://idp.example.com/metadata.php',
      acsUrl: 'http://sp.example.com/demo1/index.php?acs',
      claims: {
        raw: {
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress': 'jackson@example.com',
        },
      },
      requestId: 'ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685',
      privateKey: testIdpPrivateKey,
      publicKey: testIdpPublicKey,
      sessionIndex: '_session-index-from-the-idp',
    };

    const parsed = await validate(await createSAMLResponse(json), {
      audience: json.audience,
      publicKey: testIdpPublicKey,
    });

    assert.strictEqual(parsed.sessionIndex, json.sessionIndex);
  });
});
it('parseIssuer should return the correct issuer value', async function () {
  const rawAssertion = fs.readFileSync('./test/assets/saml20.validResponse.xml').toString();
  const issuer = parseIssuer(rawAssertion);
  assert.strictEqual(issuer, 'http://idp.example.com/metadata.php');
});

it('parseIssuer should throw an error if rawAssertion is not provided', async function () {
  try {
    parseIssuer('');
  } catch (error) {
    assert.strictEqual((error as Error).message, 'rawAssertion is required.');
  }
});

it('parseIssuer should return undefined if Issuer element is missing', async function () {
  const rawAssertion = fs.readFileSync('./test/assets/saml20.noIssuerResponse.xml').toString();
  const issuer = parseIssuer(rawAssertion);
  assert.strictEqual(issuer, undefined);
});

it('keeps tabs and line feeds in claim names and values through a round trip', async function () {
  const name = 'department\tcode';
  const value = 'line 1\nline 2\ttabbed';
  const response = await createSAMLResponse({
    audience: 'http://sp.example.com/demo1/metadata.php',
    issuer: 'http://idp.example.com/metadata.php',
    acsUrl: 'http://sp.example.com/demo1/index.php?acs',
    claims: { email: 'jackson@example.com', raw: { [name]: value } },
    requestId: '_request',
    privateKey: testIdpPrivateKey,
    publicKey: testIdpPublicKey,
  });
  const profile = await validate(response, {
    audience: 'http://sp.example.com/demo1/metadata.php',
    publicKey: testIdpPublicKey,
  });
  assert.strictEqual(profile.claims[name], value);
});

it('Should create a SAML response with nameFormat basic', async function () {
  const json = {
    audience: 'http://sp.example.com/demo1/metadata.php',
    issuer: 'http://idp.example.com/metadata.php',
    acsUrl: 'http://sp.example.com/demo1/index.php?acs',
    claims: {
      raw: {
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier':
          '_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7',
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress': 'jackson@example.com',
        groups: ['admin,owner', 'user'],
        'urn:oid:0.9.2342.19200300.100.1.1': 'urn:oid:0.9.2342.19200300.100.1.1',
        'urn:oid:0.9.2342.19200300.100.1.3': 'urn:oid:0.9.2342.19200300.100.1.3',
        'urn:oid:2.5.4.42': 'urn:oid:2.5.4.42',
        'urn:oid:2.5.4.4': 'urn:oid:2.5.4.4',
        'urn:oid:2.5.4.12': 'urn:oid:2.5.4.12',
        'urn:oid:0.9.2342.19200300.100.1.60': 'urn:oid:0.9.2342.19200300.100.1.60',
        'urn:mace:dir:attribute-def:uid': 'urn:mace:dir:attribute-def:uid',
        'urn:mace:dir:attribute-def:mail': 'urn:mace:dir:attribute-def:mail',
        'urn:mace:dir:attribute-def:givenName': 'urn:mace:dir:attribute-def:givenName',
        'urn:mace:dir:attribute-def:sn': 'urn:mace:dir:attribute-def:sn',
        'urn:mace:dir:attribute-def:title': 'urn:mace:dir:attribute-def:title',
        'urn:mace:dir:attribute-def:jpegPhoto': 'urn:mace:dir:attribute-def:jpegPhoto',
      },
    },
    requestId: 'ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685',
    privateKey: testIdpPrivateKey,
    publicKey: testIdpPublicKey,
  };

  const response = await createSAMLResponse(json);

  assert.strictEqual(
    response.includes(
      '<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7</saml:AttributeValue></saml:Attribute><saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">jackson@example.com</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">admin,owner</saml:AttributeValue><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">user</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.1" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:oid:0.9.2342.19200300.100.1.1</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.3" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:oid:0.9.2342.19200300.100.1.3</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:oid:2.5.4.42" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:oid:2.5.4.42</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:oid:2.5.4.4" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:oid:2.5.4.4</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:oid:2.5.4.12" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:oid:2.5.4.12</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.60" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:oid:0.9.2342.19200300.100.1.60</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:mace:dir:attribute-def:uid" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:mace:dir:attribute-def:uid</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:mace:dir:attribute-def:mail" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:mace:dir:attribute-def:mail</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:mace:dir:attribute-def:givenName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:mace:dir:attribute-def:givenName</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:mace:dir:attribute-def:sn" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:mace:dir:attribute-def:sn</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:mace:dir:attribute-def:title" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:mace:dir:attribute-def:title</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:mace:dir:attribute-def:jpegPhoto" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">urn:mace:dir:attribute-def:jpegPhoto</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>'
    ),
    true
  );
});

it('validate should throw error if both publicKey and thumbprint are provided', async function () {
  try {
    await validate(validResponse, {
      audience: validateOpts.audience,
      publicKey: certificate,
      thumbprint: 'thumbprint',
    });
  } catch (error) {
    assert.strictEqual(
      (error as Error).message,
      'You should provide either cert or certThumbprint, not both'
    );
  }
});

it('validate should throw error if rawAssertion is empty', async function () {
  try {
    await validate('', { audience: SP, publicKey: certificate });
  } catch (error) {
    assert.strictEqual((error as Error).message, 'rawAssertion is required.');
  }
});

it('Should create a SAML response with default ttlInMinutes', async function () {
  const json = {
    audience: 'http://sp.example.com/demo1/metadata.php',
    issuer: 'http://idp.example.com/metadata.php',
    acsUrl: 'http://sp.example.com/demo1/index.php?acs',
    claims: {
      raw: {
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier':
          '_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7',
      },
    },
    requestId: 'ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685',
    privateKey: testIdpPrivateKey,
    publicKey: testIdpPublicKey,
  };

  const response = await createSAMLResponse(json);

  // Extract NotOnOrAfter and NotBefore from the Conditions element
  const notOnOrAfterMatch = response.match(/NotOnOrAfter="([^"]+)"/);
  const notBeforeMatch = response.match(/NotBefore="([^"]+)"/);

  assert.ok(notOnOrAfterMatch, 'NotOnOrAfter attribute should exist');
  assert.ok(notBeforeMatch, 'NotBefore attribute should exist');

  const notOnOrAfter = new Date(notOnOrAfterMatch[1]);
  const notBefore = new Date(notBeforeMatch[1]);

  // The difference should be exactly 10 minutes + 5 minutes for clock skew tolerance
  const diffInMinutes = (notOnOrAfter.getTime() - notBefore.getTime()) / (1000 * 60);
  assert.strictEqual(diffInMinutes, 10 + 5); // Adding 5 minutes for clock skew tolerance
});

it('Should create a SAML response with custom ttlInMinutes', async function () {
  const ttlInMinutes = 30;
  const json = {
    audience: 'http://sp.example.com/demo1/metadata.php',
    issuer: 'http://idp.example.com/metadata.php',
    acsUrl: 'http://sp.example.com/demo1/index.php?acs',
    claims: {
      raw: {
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier':
          '_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7',
      },
    },
    requestId: 'ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685',
    privateKey: testIdpPrivateKey,
    publicKey: testIdpPublicKey,
    ttlInMinutes,
  };

  const response = await createSAMLResponse(json);

  // Extract NotOnOrAfter and NotBefore from the Conditions element
  const notOnOrAfterMatch = response.match(/NotOnOrAfter="([^"]+)"/);
  const notBeforeMatch = response.match(/NotBefore="([^"]+)"/);

  assert.ok(notOnOrAfterMatch, 'NotOnOrAfter attribute should exist');
  assert.ok(notBeforeMatch, 'NotBefore attribute should exist');

  const notOnOrAfter = new Date(notOnOrAfterMatch[1]);
  const notBefore = new Date(notBeforeMatch[1]);

  // The difference should be exactly ttlInMinutes
  const diffInMinutes = (notOnOrAfter.getTime() - notBefore.getTime()) / (1000 * 60);
  assert.strictEqual(diffInMinutes, ttlInMinutes + 5); // Adding 5 minutes for clock skew tolerance
});

describe('validate() with an assertion encrypted before the Response was signed', function () {
  // Some IdPs (OpenAthens, for one) sign the Response over the
  // <EncryptedAssertion>, so the signature only verifies against the original,
  // still-encrypted document. validate() falls back to that check.
  let signedEncrypted: string;

  before(async function () {
    signedEncrypted = signXml(buildResponse(await encryptAssertion(buildAssertion())), RESPONSE_XPATH);
  });

  const options = (extra: Record<string, unknown> = {}) => ({
    privateKey: testIdpKey,
    publicKey: testIdpCert,
    audience: SP,
    inResponseTo: REQUEST_ID,
    recipient: ACS,
    ...extra,
  });

  it('accepts it and returns the decrypted profile', async function () {
    const profile = await validate(signedEncrypted, options());
    assert.strictEqual(profile.issuer, IDP);
    assert.strictEqual(profile.audience, SP);
    assert.strictEqual(profile.sessionIndex, '_session-1');
    assert.deepStrictEqual(profile.nameId, {
      value: 'jo@example.com',
      format: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    });
    assert.strictEqual(profile.assertionId, '_assertion-1');
    assert.strictEqual(
      profile.claims['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress'],
      'jo@example.com'
    );
  });

  it('rejects it when the signed Response was tampered with', async function () {
    const tampered = signedEncrypted.replace(
      `Destination="${ACS}"`,
      'Destination="https://evil.example.com/acs"'
    );
    assert.notStrictEqual(tampered, signedEncrypted);
    await assert.rejects(validate(tampered, options()), { message: 'Invalid assertion signature.' });
  });

  it('rejects it when the signing certificate is not trusted', async function () {
    await assert.rejects(validate(signedEncrypted, options({ publicKey: certificate })), /Invalid assertion/);
  });

  for (const [label, publicKey] of [
    ['active certificate first', [testIdpCert, certificate].join(',')],
    ['active certificate last', [certificate, testIdpCert].join(',')],
    ['duplicate certificates', [testIdpCert, testIdpCert].join(',')],
  ]) {
    it(`accepts the encrypted Response with ${label}`, async function () {
      const profile = await validate(signedEncrypted, options({ publicKey }));
      assert.deepStrictEqual(profile, await validate(signedEncrypted, options()));
    });

    it(`rejects a tampered encrypted Response with ${label}`, async function () {
      const tampered = signedEncrypted.replace(
        `Destination="${ACS}"`,
        'Destination="https://evil.example.com/acs"'
      );
      assert.notStrictEqual(tampered, signedEncrypted);
      await assert.rejects(validate(tampered, options({ publicKey })), {
        message: 'Invalid assertion signature.',
      });
    });

    it(`still checks the audience with ${label}`, async function () {
      await assert.rejects(
        validate(signedEncrypted, options({ publicKey, audience: 'https://wrong.example.com' })),
        /Invalid audience/
      );
    });

    it(`still checks request correlation with ${label}`, async function () {
      await assert.rejects(
        validate(signedEncrypted, options({ publicKey, inResponseTo: '_wrong-request' })),
        /Invalid InResponseTo/
      );
    });
  }

  it('rejects the encrypted Response when none of the certificates is trusted', async function () {
    await assert.rejects(
      validate(signedEncrypted, options({ publicKey: [certificate, certificate].join(',') })),
      /Invalid assertion/
    );
  });

  it('rejects it when no decryption key is supplied', async function () {
    await assert.rejects(validate(signedEncrypted, options({ privateKey: undefined })), {
      message: 'Exception of Assertion Decryption.',
    });
  });
});

describe('validate() with a WS-Trust RequestSecurityTokenResponse (ADFS over WS-Federation)', function () {
  const rstr = (token: string) =>
    '<t:RequestSecurityTokenResponse xmlns:t="http://schemas.xmlsoap.org/ws/2005/02/trust" Id="_rstr-1">' +
    '<t:Lifetime><wsu:Created xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">' +
    new Date().toISOString() +
    '</wsu:Created></t:Lifetime>' +
    `<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy"><wsa:EndpointReference xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:Address>${SP}</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>` +
    `<t:RequestedSecurityToken>${token}</t:RequestedSecurityToken>` +
    '</t:RequestSecurityTokenResponse>';

  // An enveloped signature over the whole RequestSecurityTokenResponse.
  const signEnvelope = (xml: string) => {
    const sig = new SignedXml({
      privateKey: testIdpKey,
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    });
    sig.addReference({
      xpath: '/*',
      transforms: [
        'http://www.w3.org/2000/09/xmldsig#enveloped-signature',
        'http://www.w3.org/2001/10/xml-exc-c14n#',
      ],
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    });
    sig.computeSignature(xml, { location: { reference: '/*', action: 'append' } });
    return sig.getSignedXml();
  };

  it('accepts a signed Assertion inside an unsigned RequestSecurityTokenResponse', async function () {
    const assertion = signXml(buildAssertion(), ASSERTION_XPATH).replace(/^<\?xml[^>]*>/, '');
    const profile = await validate(rstr(assertion), { publicKey: testIdpCert, audience: SP });
    assert.strictEqual(profile.issuer, IDP);
    assert.strictEqual(profile.assertionId, '_assertion-1');
  });

  it('accepts an Assertion inside a signed RequestSecurityTokenResponse', async function () {
    const profile = await validate(signEnvelope(rstr(buildAssertion())), {
      publicKey: testIdpCert,
      audience: SP,
    });
    assert.strictEqual(profile.issuer, IDP);
    assert.strictEqual(profile.assertionId, '_assertion-1');
  });

  it('rejects a signed RequestSecurityTokenResponse whose Assertion was changed', async function () {
    const tampered = signEnvelope(rstr(buildAssertion())).replace('jo@example.com', 'eve@example.com');
    await assert.rejects(validate(tampered, { publicKey: testIdpCert, audience: SP }), {
      message: 'Invalid assertion signature.',
    });
  });

  it('runs the usual checks on the Assertion inside a signed RequestSecurityTokenResponse', async function () {
    await assert.rejects(
      validate(signEnvelope(rstr(buildAssertion())), {
        publicKey: testIdpCert,
        audience: 'https://other.example.com',
      }),
      { message: 'Invalid audience.' }
    );
  });
});

describe('validate() edge cases', function () {
  it('uses the first Assertion when a signed Response carries several', async function () {
    const response = signXml(
      buildResponse(buildAssertion({ id: '_first' }) + buildAssertion({ id: '_second' })),
      RESPONSE_XPATH
    );
    const profile = await validate(response, { publicKey: testIdpCert, audience: SP });
    assert.strictEqual(profile.assertionId, '_first');
  });

  // validate() parses the document once before sanitizeXML strips &#xd; and
  // once after, so the second parse must catch a DTD keyword it assembles.
  it('rejects a DTD keyword that sanitizeXML assembles', async function () {
    for (const inner of ['<!-- <!DOC&#xd;TYPE x> -->', '<![CDATA[<!EN&#xD;TITY x>]]>']) {
      await assert.rejects(
        validate(buildResponse(inner), { publicKey: testIdpCert, audience: SP }),
        (error: WrapError) => {
          assert.strictEqual(error.message, 'An error occurred trying to parse XML assertion.');
          assert.strictEqual(error.inner, doctypeNotAllowedError);
          return true;
        }
      );
    }
  });

  it('rejects a signed Response without an Assertion', async function () {
    await assert.rejects(
      validate(signXml(buildResponse(''), RESPONSE_XPATH), { publicKey: testIdpCert, audience: SP }),
      {
        message: 'Invalid assertion.',
      }
    );
  });

  it('rejects a signed Assertion that has no Version', async function () {
    const response = signXml(
      `<samlp:Response xmlns:samlp="${PROTOCOL_NS}" xmlns:saml="${ASSERTION_NS}">` +
        `<saml:Issuer>${IDP}</saml:Issuer>` +
        `<saml:Assertion><saml:Issuer>${IDP}</saml:Issuer></saml:Assertion></samlp:Response>`,
      RESPONSE_XPATH
    );
    await assert.rejects(validate(response, { audience: SP, publicKey: testIdpCert }), {
      message: 'SAML Assertion version not supported.',
    });
  });

  it('wraps a failure while reading attributes', async function () {
    // An <Attribute> without a Name has no attributes at all, so reading its
    // Name throws inside the claims parser.
    const response = signXml(
      buildResponse(
        buildAssertion({
          attributes:
            '<saml:AttributeStatement><saml:Attribute><saml:AttributeValue>x</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>',
        })
      ),
      RESPONSE_XPATH
    );
    await assert.rejects(validate(response, { audience: SP, publicKey: testIdpCert }), (error: WrapError) => {
      assert(error instanceof WrapError);
      assert.strictEqual(error.message, 'An error occurred trying to parse assertion.');
      assert(error.inner instanceof Error);
      return true;
    });
  });
});

describe('validate() requires an audience', function () {
  const signed = () => signXml(buildResponse(buildAssertion()), RESPONSE_XPATH);
  const missing: [string, unknown][] = [
    ['omitted', undefined],
    ['an empty string', ''],
    ['an empty list', []],
    ['a list with an empty string', [SP, '']],
    ['not a string', 42],
  ];

  for (const [name, audience] of missing) {
    it(`rejects an audience that is ${name}`, async function () {
      await assert.rejects(
        validate(signed(), { publicKey: testIdpCert, audience } as unknown as ValidateOptions),
        { message: 'audience is required.' }
      );
    });
  }
});

describe('validate() matches audiences exactly', function () {
  const signedFor = (audience: string) =>
    signXml(buildResponse(buildAssertion({ audienceRestrictions: [[audience]] })), RESPONSE_XPATH);

  it('accepts an assertion whose Audience equals the expected one', async function () {
    const profile = await validate(signedFor(SP), { publicKey: testIdpCert, audience: SP });
    assert.strictEqual(profile.audience, SP);
  });

  // A prefix match let an assertion issued for https://sp.example.com/metadata.evil.example
  // pass as one for https://sp.example.com/metadata.
  it('rejects an assertion whose Audience only starts with the expected one', async function () {
    await assert.rejects(
      validate(signedFor(`${SP}.evil.example`), { publicKey: testIdpCert, audience: SP }),
      {
        message: 'Invalid audience.',
      }
    );
  });

  it('rejects an assertion whose Audience is a prefix of the expected one', async function () {
    await assert.rejects(
      validate(signedFor('https://sp.example.com'), { publicKey: testIdpCert, audience: SP }),
      { message: 'Invalid audience.' }
    );
  });

  it('rejects an expected audience that is a prefix of one in a list', async function () {
    await assert.rejects(
      validate(signedFor(`${SP}/x`), { publicKey: testIdpCert, audience: ['https://z.example.com', SP] }),
      { message: 'Invalid audience.' }
    );
  });
});

describe('validate() audience checks on signed responses', function () {
  const signedWith = (audienceRestrictions: string[][]) =>
    signXml(buildResponse(buildAssertion({ audienceRestrictions })), RESPONSE_XPATH);
  const options = { publicKey: testIdpCert, audience: SP };

  it('accepts an assertion that lists the SP among several audiences', async function () {
    const profile = await validate(signedWith([['https://other.example.com', SP]]), options);
    assert.strictEqual(profile.issuer, IDP);
    assert.strictEqual(profile.audience, 'https://other.example.com');
    assert.deepStrictEqual(profile.audiences, ['https://other.example.com', SP]);
  });

  it('returns the audience of an assertion with a single Audience', async function () {
    const profile = await validate(signedWith([[SP]]), options);
    assert.strictEqual(profile.audience, SP);
    assert.deepStrictEqual(profile.audiences, [SP]);
  });

  it('rejects an assertion whose audiences do not include the SP', async function () {
    await assert.rejects(
      validate(signedWith([['https://a.example.com', 'https://b.example.com']]), options),
      {
        message: 'Invalid audience.',
      }
    );
  });

  it('requires every AudienceRestriction to name the SP', async function () {
    const profile = await validate(signedWith([[SP], ['https://other.example.com', SP]]), options);
    assert.strictEqual(profile.issuer, IDP);
    assert.strictEqual(profile.audience, SP);
    assert.deepStrictEqual(profile.audiences, [SP, 'https://other.example.com', SP]);
    await assert.rejects(validate(signedWith([[SP], ['https://other.example.com']]), options), {
      message: 'Invalid audience.',
    });
  });
});

describe('validate() on an unsigned response', function () {
  it('rejects it and keeps the reason in inner', async function () {
    await assert.rejects(
      validate(buildResponse(buildAssertion()), { audience: SP, publicKey: testIdpCert }),
      (error: WrapError) => {
        assert.strictEqual(error.message, 'Invalid assertion.');
        assert.strictEqual(error.inner?.message, 'invalid signature: no Signature element found');
        return true;
      }
    );
  });
});

describe('validate() error handling', function () {
  const signedResponse = () => signXml(buildResponse(buildAssertion()), RESPONSE_XPATH);

  it('wraps an unexpected failure inside the assertion checks', async function () {
    const original = saml20.validateExpiration;
    saml20.validateExpiration = () => {
      throw new Error('boom');
    };
    try {
      await assert.rejects(
        validate(signedResponse(), { audience: SP, publicKey: testIdpCert }),
        (error: WrapError) => {
          assert(error instanceof WrapError);
          assert.strictEqual(error.message, 'An error occurred trying to validate the assertion.');
          assert.strictEqual(error.inner?.message, 'boom');
          return true;
        }
      );
    } finally {
      saml20.validateExpiration = original;
    }
  });

  it('wraps a failing replay validator and keeps its error in inner', async function () {
    await assert.rejects(
      validate(signedResponse(), {
        audience: SP,
        publicKey: testIdpCert,
        assertionReplayValidator: async () => {
          throw new Error('store unavailable');
        },
      }),
      (error: WrapError) => {
        assert.strictEqual(error.message, 'An error occurred during assertion replay validation.');
        assert.strictEqual(error.inner?.message, 'store unavailable');
        return true;
      }
    );
  });

  it('settles every failure path without an unhandled rejection', async function () {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    try {
      const signed = signedResponse();
      const attempts: [string, Record<string, unknown>][] = [
        ['', { publicKey: testIdpCert, audience: SP }],
        [signed, {}],
        [signed, { publicKey: testIdpCert }],
        [signed, { publicKey: testIdpCert, thumbprint: 'x', audience: SP }],
        ['<a><b></a>', { publicKey: testIdpCert, audience: SP }],
        [buildResponse(''), { publicKey: testIdpCert, audience: SP }],
        [buildResponse(buildAssertion()), { publicKey: testIdpCert, audience: SP }],
        [signed.replace('jo@example.com', 'eve@example.com'), { publicKey: testIdpCert, audience: SP }],
        [signed, { publicKey: certificate, audience: SP }],
        [signed, { publicKey: testIdpCert, audience: 'https://other.example.com' }],
        [signed, { publicKey: testIdpCert, audience: SP, inResponseTo: '_other' }],
        [signed, { publicKey: testIdpCert, audience: SP, recipient: 'https://other.example.com/acs' }],
        [signed, { publicKey: testIdpCert, audience: SP, assertionReplayValidator: () => true }],
      ];
      for (const [xml, options] of attempts) {
        await assert.rejects(validate(xml, options as unknown as ValidateOptions));
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
      assert.deepStrictEqual(unhandled, []);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });
});

describe('validate() with a hybrid post-quantum signature', function () {
  const asset = (name: string) => fs.readFileSync(`./test/assets/certificates/${name}`).toString();
  const XMLDSIG = 'http://www.w3.org/2000/09/xmldsig#';
  const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
  const EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
  const EXTENSIONS_XPATH = `/*/*[local-name(.)="Extensions" and namespace-uri(.)="${PROTOCOL_NS}"]`;
  const mldsa65Cert = asset('mldsa65Cert.crt');
  const issuer = `<saml:Issuer>${IDP}</saml:Issuer>`;
  const withExtensions = (response: string) =>
    response.replace(issuer, `${issuer}<samlp:Extensions></samlp:Extensions>`);

  // Builds the post-quantum half the way signHybridResponse does, with one
  // part of it changed, so each check of the verifier is reached with a
  // signature that verifies.
  type Variant = {
    key?: string;
    canonicalization?: string;
    transforms?: string[];
    xpath?: string;
    filter?: string;
    referenceXPath?: string;
    extraReference?: boolean;
    digestAlgorithm?: string;
    prefixList?: string[];
    transformChild?: number;
    xpathChild?: boolean;
    xpathNamespace?: string;
    xpathTwice?: boolean;
    extra?: 'Signature' | 'SignedInfo' | 'Reference' | 'CanonicalizationMethod';
    keyInfo?: string;
  };
  const signPostQuantum = (xml: string, variant: Variant = {}) => {
    const key = asset(variant.key ?? 'mldsa65Key.pem');
    const { signatureAlgorithm, digestAlgorithm } = signingAlgorithmFor(key);
    const sig = new SignedXml({
      privateKey: key,
      signatureAlgorithm,
      canonicalizationAlgorithm: variant.canonicalization ?? EXC_C14N,
      getKeyInfoContent: PubKeyInfo(variant.keyInfo ? asset(variant.keyInfo) : mldsa65Cert),
    });
    registerAlgorithms(sig);
    sig.CanonicalizationAlgorithms[FILTER2_NS] = RootSignaturesFilter;
    const internals = sig as unknown as {
      addAllReferences: (doc: Document, signature: Element, ...rest: unknown[]) => void;
    };
    const addAllReferences = internals.addAllReferences.bind(sig);
    internals.addAllReferences = (doc, signature, ...rest) => {
      addAllReferences(doc, signature, ...rest);
      const transforms = Array.from(signature.getElementsByTagNameNS(XMLDSIG, 'Transform'));
      for (const transform of transforms) {
        if (transform.getAttribute('Algorithm') === FILTER2_NS) {
          const xpath = doc.createElementNS(variant.xpathNamespace ?? FILTER2_NS, 'dsig-xpath:XPath');
          xpath.setAttribute('Filter', variant.filter ?? 'subtract');
          xpath.appendChild(doc.createTextNode(variant.xpath ?? HYBRID_FILTER_XPATH));
          if (variant.xpathChild) {
            xpath.appendChild(doc.createElementNS('urn:x', 'x:Extra'));
          }
          transform.appendChild(xpath);
          if (variant.xpathTwice) {
            transform.appendChild(xpath.cloneNode(true));
          }
        }
      }
      if (variant.extra) {
        const [parent] =
          variant.extra === 'Signature'
            ? [signature]
            : Array.from(signature.getElementsByTagNameNS(XMLDSIG, variant.extra));
        parent.appendChild(doc.createElementNS('urn:x', 'x:Extra'));
      }
      if (variant.transformChild !== undefined) {
        transforms[variant.transformChild].appendChild(doc.createElementNS('urn:x', 'x:Extra'));
      }
    };
    sig.addReference({
      xpath: variant.referenceXPath ?? '/*',
      transforms: variant.transforms ?? [ENVELOPED, FILTER2_NS, EXC_C14N],
      digestAlgorithm: variant.digestAlgorithm ?? digestAlgorithm,
      inclusiveNamespacesPrefixList: variant.prefixList,
    });
    if (variant.extraReference) {
      sig.addReference({ xpath: ASSERTION_PATH, transforms: [ENVELOPED, EXC_C14N], digestAlgorithm });
    }
    sig.computeSignature(xml, { location: { reference: EXTENSIONS_XPATH, action: 'append' } });
    return sig.getSignedXml();
  };
  const ASSERTION_PATH = '/*/*[local-name(.)="Assertion"]';

  // A hybrid Response, with `change` applied between the post-quantum and the
  // classical signature, as a signer able to forge the classical one could.
  const hybrid = (variant: Variant = {}, change = (xml: string) => xml) =>
    signXml(
      change(signPostQuantum(withExtensions(buildResponse(buildAssertion())), variant)),
      RESPONSE_XPATH
    );

  const options = (postQuantum?: ValidateOptions['postQuantum']): ValidateOptions => ({
    publicKey: testIdpCert,
    audience: SP,
    inResponseTo: REQUEST_ID,
    recipient: ACS,
    postQuantum,
  });
  const required = { publicKey: mldsa65Cert, required: true };

  const rejects = async (xml: string, opts: ValidateOptions, inner: string | RegExp) => {
    await assert.rejects(validate(xml, opts), (error: WrapError) => {
      assert.strictEqual(error.message, 'Invalid post-quantum signature.');
      if (typeof inner === 'string') {
        assert.strictEqual(error.inner?.message, inner);
      } else {
        assert.match(error.inner?.message ?? '', inner);
      }
      return true;
    });
  };

  it('accepts a Response from signHybridResponse when the post-quantum signature is required', async function () {
    const signed = signHybridResponse(buildResponse(buildAssertion()), {
      classical: { privateKey: testIdpKey, publicKey: testIdpCert },
      postQuantum: { privateKey: asset('mldsa65Key.pem'), publicKey: mldsa65Cert },
    });
    const profile = await validate(signed, options(required));
    assert.strictEqual(profile.issuer, IDP);
    assert.strictEqual(profile.nameId?.value, 'jo@example.com');
  });

  it('accepts the helper-built Response the same way', async function () {
    assert.strictEqual((await validate(hybrid(), options(required))).issuer, IDP);
  });

  it('verifies only the classical signature when postQuantum is not set', async function () {
    assert.strictEqual((await validate(hybrid({ key: 'mldsa44Key.pem' }), options())).issuer, IDP);
  });

  it('requires the post-quantum certificate when postQuantum is set', async function () {
    await assert.rejects(validate(hybrid(), options({ publicKey: '' })), {
      message: 'postQuantum.publicKey is required.',
    });
  });

  it('accepts a Response without one unless it is required', async function () {
    const classical = signXml(buildResponse(buildAssertion()), RESPONSE_XPATH);
    const optional = { publicKey: mldsa65Cert };
    assert.strictEqual((await validate(classical, options(optional))).issuer, IDP);
    await rejects(classical, options(required), 'the post-quantum signature is missing');
  });

  it('rejects a Response whose post-quantum signature was removed and the classical one redone', async function () {
    const stripped = hybrid({}, (xml) =>
      xml.replace(/<Signature [\s\S]*<\/Signature>(?=<\/samlp:Extensions>)/, '')
    );
    assert(!stripped.includes('ml-dsa'));
    await rejects(stripped, options(required), 'the post-quantum signature is missing');
  });

  it('rejects content changed after the post-quantum signature, even when it is not required', async function () {
    const changed = hybrid({}, (xml) => xml.replace('jo@example.com', 'eve@example.com'));
    assert(changed.includes('eve@example.com'));
    await rejects(changed, options({ publicKey: mldsa65Cert }), 'the post-quantum signature does not verify');
  });

  it('rejects a post-quantum signature by another key, even when it is not required', async function () {
    await rejects(
      hybrid({ key: 'mldsa44Key.pem', keyInfo: 'mldsa44Cert.crt' }),
      options({ publicKey: mldsa65Cert }),
      'the post-quantum signature does not verify'
    );
  });

  it('accepts one of several configured post-quantum certificates', async function () {
    const publicKey = [asset('mldsa44Cert.crt'), mldsa65Cert].join(',');
    assert.strictEqual((await validate(hybrid(), options({ publicKey, required: true }))).issuer, IDP);
  });

  it('refuses a post-quantum signature that is not ML-DSA', async function () {
    await rejects(
      hybrid({ key: 'testIdpKey.pem' }),
      options(required),
      "signature algorithm 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' is not allowed"
    );
  });

  it('refuses a classical post-quantum signature even when the allowlist and certificates name it', async function () {
    const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
    await rejects(
      hybrid({ key: 'testIdpKey.pem', keyInfo: 'testIdpCert.crt' }),
      options({ publicKey: testIdpCert, required: true, allowedSignatureAlgorithms: [RSA_SHA256] }),
      `signature algorithm '${RSA_SHA256}' is not allowed`
    );
  });

  it('requires the classical signature on the Response when there is a post-quantum one', async function () {
    const assertionOnly = signPostQuantum(
      withExtensions(buildResponse(signXml(buildAssertion(), ASSERTION_XPATH)))
    );
    assert.strictEqual((await validate(assertionOnly, options())).issuer, IDP);
    await rejects(
      assertionOnly,
      options({ publicKey: mldsa65Cert }),
      'the Response signature does not verify'
    );
    const untrustedRoot = sign(
      signPostQuantum(withExtensions(buildResponse(signXml(buildAssertion(), ASSERTION_XPATH)))),
      asset('ecdsaP256Key.pem'),
      asset('ecdsaP256Cert.crt'),
      RESPONSE_XPATH
    );
    assert.strictEqual((await validate(untrustedRoot, options())).issuer, IDP);
    await rejects(
      untrustedRoot,
      options({ publicKey: mldsa65Cert }),
      'the Response signature does not verify'
    );

    const rootSignsAssertion = new SignedXml({
      privateKey: testIdpKey,
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      canonicalizationAlgorithm: EXC_C14N,
    });
    rootSignsAssertion.addReference({
      xpath: ASSERTION_PATH,
      transforms: [ENVELOPED, EXC_C14N],
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    });
    rootSignsAssertion.computeSignature(signPostQuantum(withExtensions(buildResponse(buildAssertion()))), {
      location: { reference: '/*/*[local-name(.)="Issuer"]', action: 'after' },
    });
    const assertionByRoot = rootSignsAssertion.getSignedXml();
    assert.strictEqual((await validate(assertionByRoot, options())).issuer, IDP);
    await rejects(
      assertionByRoot,
      options({ publicKey: mldsa65Cert }),
      'the Response signature does not verify'
    );
  });

  it('signs the Response by its ID when it also has an Id attribute', async function () {
    const signed = signHybridResponse(
      buildResponse(buildAssertion()).replace('ID="_response-1"', 'ID="_response-1" Id="_other"'),
      {
        classical: { privateKey: testIdpKey, publicKey: testIdpCert },
        postQuantum: { privateKey: asset('mldsa65Key.pem'), publicKey: mldsa65Cert },
      }
    );
    assert.strictEqual((await validate(signed, options(required))).issuer, IDP);
  });

  it('applies the post-quantum algorithm allowlists', async function () {
    const ML_DSA_65 = 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65';
    const SHA512 = 'http://www.w3.org/2001/04/xmlenc#sha512';
    await rejects(
      hybrid(),
      options({
        ...required,
        allowedSignatureAlgorithms: ['http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87'],
      }),
      `signature algorithm '${ML_DSA_65}' is not allowed`
    );
    const sha512 = hybrid({ digestAlgorithm: SHA512 });
    assert.strictEqual((await validate(sha512, options(required))).issuer, IDP);
    await rejects(
      sha512,
      options({ ...required, allowedHashAlgorithms: ['http://www.w3.org/2001/04/xmlenc#sha256'] }),
      `digest algorithm '${SHA512}' is not allowed`
    );
    await rejects(
      hybrid({ digestAlgorithm: 'http://www.w3.org/2000/09/xmldsig#sha1' }),
      options(required),
      "digest algorithm 'http://www.w3.org/2000/09/xmldsig#sha1' is not allowed"
    );
  });

  it('checks the SignatureContext', async function () {
    const signed = signHybridResponse(buildResponse(buildAssertion()), {
      classical: { privateKey: testIdpKey, publicKey: testIdpCert },
      postQuantum: {
        privateKey: asset('mldsa65Key.pem'),
        publicKey: mldsa65Cert,
        signatureContext: 'saml-hybrid',
      },
    });
    assert.strictEqual(
      (await validate(signed, options({ ...required, signatureContext: 'saml-hybrid' }))).issuer,
      IDP
    );
    await rejects(
      signed,
      options({ ...required, signatureContext: 'other' }),
      'invalid signature: SignatureContext does not match the expected context'
    );
  });

  for (const [label, variant, inner] of [
    [
      'content in CanonicalizationMethod',
      { extra: 'CanonicalizationMethod' },
      'CanonicalizationMethod must be exclusive C14N',
    ],
    [
      'another canonicalization',
      { canonicalization: 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments' },
      'CanonicalizationMethod must be exclusive C14N',
    ],
    ['more content in Signature', { extra: 'Signature' }, 'unexpected Signature content'],
    ['more content in SignedInfo', { extra: 'SignedInfo' }, 'unexpected SignedInfo content'],
    ['more content in Reference', { extra: 'Reference' }, 'unexpected Reference content'],
    ['a second Reference', { extraReference: true }, 'SignedInfo must hold exactly one Reference'],
    [
      'a Reference to the Assertion',
      { referenceXPath: ASSERTION_PATH },
      'the Reference must point to the Response',
    ],
    ['no XPath filter', { transforms: [ENVELOPED, EXC_C14N] }, 'unexpected Transforms'],
    ['no C14N transform', { transforms: [ENVELOPED, FILTER2_NS] }, 'unexpected Transforms'],
    [
      'C14N with comments',
      { transforms: [ENVELOPED, FILTER2_NS, 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments'] },
      'unexpected Transforms',
    ],
    [
      'an extra transform',
      { transforms: [ENVELOPED, FILTER2_NS, EXC_C14N, EXC_C14N] },
      'unexpected Transforms',
    ],
    ['reordered transforms', { transforms: [FILTER2_NS, ENVELOPED, EXC_C14N] }, 'unexpected Transforms'],
    ['another XPath expression', { xpath: "/*/*[local-name()='Signature']" }, 'unexpected XPath filter'],
    ['another filter type', { filter: 'intersect' }, 'unexpected XPath filter'],
    ['an XPath element in another namespace', { xpathNamespace: 'urn:x' }, 'unexpected XPath filter'],
    ['an XPath element with a child', { xpathChild: true }, 'unexpected XPath filter'],
    ['two XPath elements', { xpathTwice: true }, 'unexpected XPath filter'],
    ['content in the enveloped-signature Transform', { transformChild: 0 }, 'unexpected Transforms'],
    ['content in the C14N Transform', { transformChild: 2 }, 'unexpected Transforms'],
    ['an InclusiveNamespaces PrefixList', { prefixList: ['saml'] }, 'unexpected Transforms'],
  ] as [string, Variant, string][]) {
    it(`refuses a post-quantum signature with ${label}`, async function () {
      await rejects(hybrid(variant), options(required), inner);
    });
  }

  it('refuses a second samlp:Extensions', async function () {
    const twice = hybrid({}, (xml) => xml.replace('<samlp:Status>', '<samlp:Extensions/><samlp:Status>'));
    await rejects(twice, options(required), 'the Response has more than one samlp:Extensions');
  });

  it('refuses a samlp:Extensions with a second or a nested Signature', async function () {
    const pq = (xml: string) => xml.match(/<Signature [\s\S]*<\/Signature>(?=<\/samlp:Extensions>)/)![0];
    const second = hybrid({}, (xml) => xml.replace('</samlp:Extensions>', `${pq(xml)}</samlp:Extensions>`));
    await rejects(second, options(required), 'samlp:Extensions must hold exactly one Signature, as a child');
    const nested = hybrid({}, (xml) => xml.replace(pq(xml), `<x:Wrap xmlns:x="urn:x">${pq(xml)}</x:Wrap>`));
    await rejects(nested, options(required), 'samlp:Extensions must hold exactly one Signature, as a child');
  });

  it('refuses an element with an ID that the post-quantum digest leaves out', async function () {
    const hidden = '<Object><x:Hidden xmlns:x="urn:x" ID="_hidden"/></Object>';
    const inPostQuantum = hybrid({}, (xml) =>
      xml.replace(
        /<\/KeyInfo><\/Signature>(?=<\/samlp:Extensions>)/,
        '<x:Hidden xmlns:x="urn:x" ID="_hidden"/>$&'
      )
    );
    assert(inPostQuantum.includes('_hidden'));
    await rejects(
      inPostQuantum,
      options(required),
      'an element the post-quantum signature does not cover has an ID'
    );
    const inClassical = hybrid().replace(/<\/Signature>(?=<samlp:Extensions>)/, `${hidden}</Signature>`);
    assert.notStrictEqual(inClassical, hybrid());
    await rejects(
      inClassical,
      options(required),
      'an element the post-quantum signature does not cover has an ID'
    );
    const onClassical = hybrid().replace(/<Signature (?=xmlns)/, '<Signature Id="_signature" ');
    assert(onClassical.includes('Id="_signature"'));
    assert.strictEqual((await validate(onClassical, options())).issuer, IDP);
    await rejects(
      onClassical,
      options(required),
      'an element the post-quantum signature does not cover has an ID'
    );
  });

  it('rejects the Assertion moved into samlp:Extensions', async function () {
    const moved = hybrid({}, (xml) => {
      const [assertion] = xml.match(/<saml:Assertion [\s\S]*<\/saml:Assertion>/)!;
      return xml.replace(assertion, '').replace('<samlp:Extensions>', `<samlp:Extensions>${assertion}`);
    });
    await rejects(moved, options(required), 'the post-quantum signature does not verify');
  });

  it('rejects a signed hybrid Response wrapped in another Response', async function () {
    const genuine = hybrid();
    const outer = (inExtensions: string, elsewhere = '') =>
      signXml(
        buildResponse(buildAssertion({ id: '_forged' }) + elsewhere)
          .replace('ID="_response-1"', 'ID="_outer"')
          .replace(issuer, `${issuer}<samlp:Extensions>${inExtensions}</samlp:Extensions>`),
        RESPONSE_XPATH
      );
    await rejects(
      outer(genuine),
      options(required),
      'samlp:Extensions must hold exactly one Signature, as a child'
    );
    await rejects(
      outer('', `<x:Wrap xmlns:x="urn:x">${genuine}</x:Wrap>`),
      options(required),
      'the post-quantum signature is missing'
    );
  });

  it('verifies an ML-DSA signature made by another implementation', function () {
    // Signed with Python lxml and cryptography, with the SignatureContext
    // "saml-hybrid" and a ds: prefix.
    const foreign = fs.readFileSync('./test/assets/mldsa65-hybrid-signed-by-cryptography.xml').toString();
    const postQuantum = { ...required, signatureContext: 'saml-hybrid' };
    verifyPostQuantumSignature(signXml(foreign, RESPONSE_XPATH), postQuantum);
    assert.throws(
      () => verifyPostQuantumSignature(foreign.replace('jo@example.com', 'eve@example.com'), postQuantum),
      { message: 'the post-quantum signature does not verify' }
    );
  });

  it('covers an encrypted assertion through the Response signature', async function () {
    const signed = signHybridResponse(buildResponse(await encryptAssertion(buildAssertion())), {
      classical: { privateKey: testIdpKey, publicKey: testIdpCert },
      postQuantum: { privateKey: asset('mldsa65Key.pem'), publicKey: mldsa65Cert },
    });
    const profile = await validate(signed, { ...options(required), privateKey: testIdpKey });
    assert.strictEqual(profile.nameId?.value, 'jo@example.com');
  });

  it('is what createSAMLResponse emits with postQuantum keys', async function () {
    const response = await createSAMLResponse({
      audience: SP,
      issuer: IDP,
      acsUrl: ACS,
      claims: { email: 'jo@example.com', raw: {} },
      requestId: REQUEST_ID,
      privateKey: testIdpKey,
      publicKey: testIdpCert,
      postQuantum: { privateKey: asset('mldsa65Key.pem'), publicKey: mldsa65Cert },
    });
    assert(response.includes('ml-dsa-65'));
    assert.strictEqual((await validate(response, options(required))).issuer, IDP);
  });
});

describe('createSAMLResponse rsaDigest and minRsaKeyBits', function () {
  const audience = 'http://sp.example.com/demo1/metadata.php';
  const base = {
    audience,
    issuer: 'http://idp.example.com/metadata.php',
    acsUrl: 'http://sp.example.com/demo1/index.php?acs',
    claims: { email: 'jackson@example.com', raw: { team: 'identity' } },
    requestId: '_request',
    privateKey: testIdpPrivateKey,
    publicKey: testIdpPublicKey,
  };
  const methods = (xml: string) =>
    Array.from(xml.matchAll(/<SignatureMethod Algorithm="([^"]+)"/g), (match) => match[1]);

  it('signs the Assertion and the Response with RSA-SHA256 by default', async function () {
    assert.deepStrictEqual(methods(await createSAMLResponse(base)), [
      'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    ]);
  });

  for (const [rsaDigest, uri] of [
    ['sha384', 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384'],
    ['sha512', 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512'],
  ] as const) {
    it(`signs both with the ${rsaDigest} rsaDigest names, and the Response validates`, async function () {
      const response = await createSAMLResponse({ ...base, rsaDigest });
      assert.deepStrictEqual(methods(response), [uri, uri]);
      const profile = await validate(response, {
        audience,
        publicKey: testIdpPublicKey,
        allowedSignatureAlgorithms: [uri],
      });
      assert.strictEqual(profile.claims.team, 'identity');
    });
  }

  it('signs the classical half of a hybrid Response with the digest rsaDigest names', async function () {
    const asset = (name: string) => fs.readFileSync(`./test/assets/certificates/${name}`).toString();
    const response = await createSAMLResponse({
      ...base,
      rsaDigest: 'sha384',
      postQuantum: { privateKey: asset('mldsa65Key.pem'), publicKey: asset('mldsa65Cert.crt') },
    });
    assert.deepStrictEqual(methods(response).sort(), [
      'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
      'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
      'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65',
    ]);
    const profile = await validate(response, {
      audience,
      publicKey: testIdpPublicKey,
      postQuantum: { publicKey: asset('mldsa65Cert.crt') },
    });
    assert.strictEqual(profile.claims.team, 'identity');
  });

  it('refuses a key shorter than minRsaKeyBits', async function () {
    await assert.rejects(createSAMLResponse({ ...base, minRsaKeyBits: 3072 }), {
      message: 'Unsupported signing key: RSA key is 2048 bits, under the minimum of 3072',
    });
  });
});
