import type { AssertionEncryption, SAMLProfile, ValidateOptions } from './typings';
import { getVersion } from './getVersion';
import { verifySignature, verifyRootSignature, sanitizeXML } from './validateSignature';
import { signHybridResponse, verifyPostQuantumSignature } from './hybrid';
import type { HybridSigningKeys } from './hybrid';
import type { SigningKeyOptions } from './algorithms';
import type { ValidateSignatureOptions } from './validateSignature';
import { decryptXml, hasEncryptedAssertion } from './decrypt';
import type { EncryptedResponse } from './decrypt';
import { select } from 'xpath';
import saml20 from './saml20';
import { parseFromString, WrapError, generateId, getAttribute } from './utils';
import { xmlToObject, buildXml, hasBareAmpersand, stripPrefix } from './xml';
import type { XmlNode, XmlValue } from './xml';
import { sign } from './sign';
import { ASSERTION_NS, PROTOCOL_NS, XML_SCHEMA_INSTANCE_NS, XML_SCHEMA_NS } from './constants';

const nameFormatUri = [
  'urn:oid:0.9.2342.19200300.100.1.1',
  'urn:oid:0.9.2342.19200300.100.1.3',
  'urn:oid:2.5.4.42',
  'urn:oid:2.5.4.4',
  'urn:oid:2.5.4.12',
  'urn:oid:0.9.2342.19200300.100.1.60',
  'urn:mace:dir:attribute-def:uid',
  'urn:mace:dir:attribute-def:mail',
  'urn:mace:dir:attribute-def:givenName',
  'urn:mace:dir:attribute-def:sn',
  'urn:mace:dir:attribute-def:title',
  'urn:mace:dir:attribute-def:jpegPhoto',
];

// A SAML response parsed once, so reading its Issuer and validating it share the parse. Made only by
// parseResponse.
export type ParsedResponse = {
  readonly xml: string;
  readonly issuer: string | undefined;
};

// The document parsed from each result's xml. Kept out of the result: a DOM cannot be frozen, and one a
// caller changed would be read for the status while the signature is checked against xml.
const parsedDocuments = new WeakMap<ParsedResponse, Document>();

const parseResponse = (rawAssertion: string): ParsedResponse => {
  if (!rawAssertion) {
    throw new Error('rawAssertion is required.');
  }

  const document = parseFromString(rawAssertion) as unknown as Document;

  const issuerValue = select(
    "/*[contains(local-name(), 'Response')]/*[local-name(.)='Issuer']",
    document
  ) as Node[];
  const issuer = issuerValue && issuerValue.length > 0 ? issuerValue[0].textContent?.toString() : undefined;

  const parsed = Object.freeze({ xml: rawAssertion, issuer });
  parsedDocuments.set(parsed, document);

  return parsed;
};

const parseIssuer = (rawAssertion: string) => parseResponse(rawAssertion).issuer;

const validate = async (
  response: string | ParsedResponse,
  options: ValidateOptions
): Promise<SAMLProfile> => {
  const parsedDocument = typeof response === 'string' ? undefined : parsedDocuments.get(response);
  let rawAssertion = typeof response === 'string' ? response : response?.xml;
  const originalAssertion = rawAssertion;
  if (!rawAssertion) {
    throw new Error('rawAssertion is required.');
  }

  if (!options || (!options.publicKey && !options.thumbprint)) {
    throw new Error('publicKey or thumbprint are options required.');
  }

  if (options.publicKey && options.thumbprint) {
    throw new Error('You should provide either cert or certThumbprint, not both');
  }

  if (options.postQuantum && !options.postQuantum.publicKey) {
    throw new Error('postQuantum.publicKey is required.');
  }

  const audiences: unknown[] = Array.isArray(options.audience) ? options.audience : [options.audience];
  if (
    audiences.length === 0 ||
    !audiences.every((audience) => typeof audience === 'string' && audience !== '')
  ) {
    throw new Error('audience is required.');
  }

  // An empty list or entry would make the check below pass for nothing, or
  // skip it; neither is what a caller who set the option wants.
  if (options.recipient !== undefined) {
    const recipients: unknown[] = Array.isArray(options.recipient)
      ? Array.from(options.recipient)
      : [options.recipient];
    if (
      recipients.length === 0 ||
      !recipients.every((recipient) => typeof recipient === 'string' && recipient !== '')
    ) {
      throw new Error('recipient must be a non-empty URL or a non-empty list of them.');
    }
  }

  // Optional algorithm allowlists and the Reference ceiling, forwarded to
  // validateSignature. Leaving them out keeps the defaults.
  const signatureOptions: ValidateSignatureOptions = {
    allowedSignatureAlgorithms: options.allowedSignatureAlgorithms,
    allowedHashAlgorithms: options.allowedHashAlgorithms,
    maxSignatureReferences: options.maxSignatureReferences,
    signatureContext: options.signatureContext,
  };

  // parseFromString reports a multi-rooted document as multiRootedXMLError.
  const document = parsedDocument ?? (parseFromString(rawAssertion) as unknown as Document);

  let encrypted: EncryptedResponse | undefined;
  const holdsCiphertext = hasEncryptedAssertion(document);
  // A Response signature that covers the ciphertext is verified before anything is decrypted.
  let signedXml: string | null = holdsCiphertext
    ? signedCiphertext(
        originalAssertion,
        document.documentElement.getAttribute('ID') ?? undefined,
        options,
        signatureOptions
      )
    : null;
  const signedAsReceived = signedXml !== null;

  if (!signedAsReceived && !(options.decryptSignedOnly && holdsCiphertext)) {
    const decryptedResponse = decryptXml(rawAssertion, options, document);
    const decAssertion = decryptedResponse.decrypted;
    rawAssertion = decryptedResponse.assertion;
    encrypted = decryptedResponse.encrypted;

    // Stop on a non-Success status. Carrying on would run signature checks and,
    // worse, the caller's replay validator, which may record the assertion as
    // used even though the response is rejected here.
    const statusError = readsAsParsed(rawAssertion, decAssertion)
      ? getStatusCodeError(document, rawAssertion)
      : getStatusCodeErrorOf(xmlToJs(rawAssertion));
    if (statusError) {
      throw statusError;
    }

    signedXml = checkSignature(rawAssertion, options, signatureOptions, decAssertion ? undefined : document);

    if (decAssertion && !signedXml) {
      // try the fallback verification where signature has been generated on the encrypted SAML by some IdPs (like OpenAthens)
      signedXml = checkSignature(originalAssertion, options, signatureOptions, document);
    }
  }

  if (!signedXml) {
    throw new Error('Invalid assertion signature.');
  }

  if (options.postQuantum) {
    try {
      if (
        verifyPostQuantumSignature(originalAssertion, options.postQuantum) &&
        !rootSignatureCoversResponse(originalAssertion, options, signatureOptions)
      ) {
        throw new Error('the Response signature does not verify');
      }
    } catch (e) {
      const error = new WrapError('Invalid post-quantum signature.');
      error.inner = e as Error;
      throw error;
    }
  }

  // With decryptSignedOnly, the only signed content that is decrypted is the response as received.
  if (
    options.decryptSignedOnly &&
    !signedAsReceived &&
    hasEncryptedAssertion(parseFromString(signedXml) as unknown as Document)
  ) {
    throw new Error('Invalid assertion signature.');
  }

  // signedXml is either: Assertion or Response XML
  // in the case of Response XML, we have to handle the Responses with the encrypted SAML Responses
  // so let's use the previous helper function to decrypt response once again (if it is one)
  // if no decryption occured, then decryptedSignedXml is just signedXml
  const { assertion: decryptedSignedXml, encrypted: signedEncrypted } = decryptXml(signedXml, {
    privateKey: options.privateKey,
    reportEncryption: options.reportEncryption,
  });

  const assertionObj = xmlToJs(decryptedSignedXml); // this is our assertion object

  // The signed content can be a Response other than the one whose status was read above.
  const signedStatusError = getStatusCodeErrorOf(assertionObj);
  if (signedStatusError) {
    throw signedStatusError;
  }

  const { assertion, signed } = parseResponseAndVersion(assertionObj);

  // checkAssertion returns the error for an assertion that fails a check.
  // Anything it throws is unexpected and is wrapped instead.
  let failure: Error | undefined;
  try {
    failure = await checkAssertion(assertion, signed, options);
  } catch (e) {
    const error = new WrapError('An error occurred trying to validate the assertion.');
    error.inner = e as Error;
    throw error;
  }
  if (failure) {
    throw failure;
  }

  const profile = parseAttributes(assertion);
  let encryption: AssertionEncryption | undefined;
  if (options.reportEncryption) {
    // The report is telemetry, so failing to produce one never fails validation.
    try {
      encryption = encryptionReporting.report({
        signedEncrypted,
        encrypted,
        assertionSigned: !assertionObj?.Response,
        original: originalAssertion,
        options,
        signatureOptions,
      });
    } catch {
      encryption = undefined;
    }
  }
  if (encryption) {
    profile.encryption = encryption;
  }
  return profile;
};

// How the assertion that validated was protected, or undefined when that
// assertion was not encrypted or cannot be told apart from another one.
const reportEncryption = ({
  signedEncrypted,
  encrypted,
  assertionSigned,
  original,
  options,
  signatureOptions,
}: {
  signedEncrypted?: EncryptedResponse;
  encrypted?: EncryptedResponse;
  assertionSigned: boolean;
  original: string;
  options: ValidateOptions;
  signatureOptions: ValidateSignatureOptions;
}): AssertionEncryption | undefined => {
  // The signed content held the ciphertext the assertion was decrypted from,
  // unless another assertion in it was the one read.
  if (signedEncrypted) {
    if (signedEncrypted.assertionCount !== 1) {
      return undefined;
    }
    return {
      dataAlgorithm: signedEncrypted.dataAlgorithm,
      keyTransportAlgorithm: signedEncrypted.keyTransportAlgorithm,
      signaturePlacement: 'response',
    };
  }
  // Otherwise the assertion was read in plaintext from the signed content,
  // which is the decrypted one only when no other assertion is present.
  if (!encrypted || encrypted.assertionCount !== 1) {
    return undefined;
  }
  // A signed assertion leaves the Response's own signature unchecked, so that
  // one is verified here; a Response verified only once decrypted never
  // covered the ciphertext.
  const covered =
    assertionSigned &&
    encrypted.responseSigned &&
    rootSignatureCoversCiphertext(original, encrypted.responseId, options, signatureOptions);
  return {
    dataAlgorithm: encrypted.dataAlgorithm,
    keyTransportAlgorithm: encrypted.keyTransportAlgorithm,
    signaturePlacement: covered ? 'response' : 'assertion_only',
  };
};

// Called through this object so tests can make it fail.
export const encryptionReporting = { report: reportEncryption };

// The Response as its own signature covers it, encrypted assertion included, or null when that signature
// does not verify over the response as received.
const signedCiphertext = (
  original: string,
  responseId: string | undefined,
  options: ValidateOptions,
  signatureOptions: ValidateSignatureOptions
): string | null => {
  let signed: string | null;
  try {
    signed = verifyRootSignature(original, options.publicKey, options.thumbprint, signatureOptions);
  } catch {
    return null;
  }
  const root = signed ? parseFromString(signed)?.documentElement : undefined;
  if (!root || !responseId || root.localName !== 'Response' || root.getAttribute('ID') !== responseId) {
    return null;
  }
  const covering = select(
    "/*[local-name(.)='Response']/*[local-name(.)='EncryptedAssertion']",
    // @ts-expect-error missing Node properties are not needed
    root.ownerDocument
  ) as Node[];
  return covering.length > 0 ? signed : null;
};

const rootSignatureCoversCiphertext = (
  original: string,
  responseId: string | undefined,
  options: ValidateOptions,
  signatureOptions: ValidateSignatureOptions
): boolean => signedCiphertext(original, responseId, options, signatureOptions) !== null;

// The ML-DSA signature leaves out the root signatures, so a hybrid Response
// also needs the classical signature over the Response itself.
const rootSignatureCoversResponse = (
  original: string,
  options: ValidateOptions,
  signatureOptions: ValidateSignatureOptions
): boolean => {
  let signed: string | null;
  try {
    signed = verifyRootSignature(original, options.publicKey, options.thumbprint, signatureOptions);
  } catch {
    return false;
  }
  // IDs are unique, or xml-crypto refuses the document, so the same ID means
  // the same element.
  const id = signed ? parseFromString(signed)?.documentElement?.getAttribute('ID') : undefined;
  return !!id && id === parseFromString(sanitizeXML(original))?.documentElement?.getAttribute('ID');
};

// Verify the signature; a thrown verification error becomes "Invalid
// assertion." with the cause in `inner`. Returns the signed XML, or null when
// the signature does not verify.
const checkSignature = (
  xml: string,
  options: ValidateOptions,
  signatureOptions: ValidateSignatureOptions,
  parsed?: Document
): string | null => {
  try {
    return verifySignature(xml, options.publicKey, options.thumbprint, signatureOptions, parsed);
  } catch (e) {
    const error = new WrapError('Invalid assertion.');
    error.inner = e as Error;
    throw error;
  }
};

// The checks on a signed assertion, in order. Returns the error to reject
// with, or undefined when every check passes.
// Values read from the signed content only (see parseResponseAndVersion).
type SignedValues = { inResponseTo?: string; signedDestination?: string };

const checkAssertion = async (
  assertion: XmlNode,
  signed: SignedValues,
  options: ValidateOptions
): Promise<Error | undefined> => {
  if (!options.bypassExpiration && !saml20.validateExpiration(assertion)) {
    return new Error('Assertion is expired.');
  }

  if (!saml20.validateAudience(assertion, options.audience)) {
    return new Error('Invalid audience.');
  }

  // Fail closed: when the caller supplies an expected InResponseTo (an
  // SP-initiated flow), the assertion must carry a matching, signed
  // InResponseTo. A missing value is a mismatch, not a reason to skip the
  // check, otherwise a captured assertion can be replayed into a different
  // login by stripping InResponseTo from the unsigned <Response> wrapper.
  if (options.inResponseTo && signed.inResponseTo !== options.inResponseTo) {
    return new Error('Invalid InResponseTo.');
  }

  // Fail closed: when the caller supplies the ACS URL(s) the response may
  // have been posted to, the signed content must name one of them (see
  // validateRecipient for the exact rule). Without this, an assertion issued for one SP endpoint
  // can be posted to another that shares the IdP signing key and the
  // audience. The unsigned <Response> wrapper is never consulted, so
  // editing its Destination cannot satisfy the check.
  if (
    options.recipient &&
    !saml20.validateRecipient(assertion, signed.signedDestination, options.recipient, {
      bypassExpiration: options.bypassExpiration,
    })
  ) {
    return new Error('Invalid Recipient.');
  }

  // Optional one-time replay protection. The library is stateless, so the
  // caller supplies the store. The callback receives the signed assertion
  // identifiers and must return true when the assertion has already been
  // seen (a replay), keying entries by assertion ID until NotOnOrAfter.
  if (typeof options.assertionReplayValidator === 'function') {
    let alreadyUsed: boolean;
    try {
      alreadyUsed = await options.assertionReplayValidator({
        assertionId: saml20.getAssertionId(assertion),
        sessionIndex: getAttribute<string | undefined>(assertion, 'AuthnStatement.@.SessionIndex'),
        // Effective expiry (Conditions or the latest bearer confirmation), so
        // the caller can size the replay-cache TTL to cover the whole window
        // an assertion can still validate.
        notOnOrAfter: saml20.getNotOnOrAfter(assertion),
        inResponseTo: signed.inResponseTo,
      });
    } catch (e) {
      const error = new WrapError('An error occurred during assertion replay validation.');
      error.inner = e as Error;
      return error;
    }
    if (alreadyUsed) {
      return new Error('Assertion has already been used (replay detected).');
    }
  }

  return undefined;
};

const xmlToJs = (rawAssertion: string) => {
  try {
    return xmlToObject(sanitizeXML(rawAssertion), { attrkey: '@', collapse: true });
  } catch (err) {
    const error = new WrapError('An error occurred trying to parse XML assertion.');
    error.inner = err as Error;
    throw error;
  }
};

// The response text is the one `document` was parsed from, unchanged by decryption and by sanitizeXML,
// which xmlToJs applies. Only then is the document read in place of xmlToJs.
const readsAsParsed = (rawAssertion: string, decrypted: boolean) =>
  !decrypted && sanitizeXML(rawAssertion) === rawAssertion;

// The element's one child element of this name, as xmlToObject names them: without the prefix. Undefined
// when there is none, or more than one.
const onlyChild = (element: Element | undefined, name: string): Element | undefined => {
  let found: Element | undefined;
  for (let node = element?.firstChild; node; node = node.nextSibling) {
    if (node.nodeType === 1 && stripPrefix((node as Element).tagName) === name) {
      if (found) {
        return undefined;
      }
      found = node as Element;
    }
  }
  return found;
};

/** The most StatusCode values a SAMLStatusError reports. */
export const MAX_STATUS_CODES = 5;

/** The most characters a SAMLStatusError keeps of one StatusCode value. */
export const MAX_STATUS_CODE_LENGTH = 256;

/** The most characters a SAMLStatusError keeps of the StatusMessage. */
export const MAX_STATUS_MESSAGE_LENGTH = 1024;

const cut = (value: string, max: number) => {
  if (value.length <= max) {
    return value;
  }
  const lastCode = value.charCodeAt(max - 1);
  return value.slice(0, lastCode >= 0xd800 && lastCode <= 0xdbff ? max - 1 : max);
};

/**
 * A response whose top-level StatusCode is not Success. The status is read before any signature is
 * verified, so statusCodes and statusMessage are whatever the sender wrote: report them to operators,
 * not to end users.
 */
export class SAMLStatusError extends Error {
  /** The StatusCode values as the response gives them, the top-level one first and each nested one after. */
  readonly statusCodes: string[];
  readonly statusMessage?: string;

  constructor(statusCodes: string[], statusMessage?: string) {
    super(`Invalid Status Code (${statusCodes[0].split(':').pop()}).`);
    this.name = 'SAMLStatusError';
    this.statusCodes = statusCodes
      .slice(0, MAX_STATUS_CODES)
      .map((code) => cut(code, MAX_STATUS_CODE_LENGTH));
    const message = statusMessage?.trim();
    if (message) {
      this.statusMessage = cut(message, MAX_STATUS_MESSAGE_LENGTH);
    }
  }
}

// The StatusCode values, outermost first, and the StatusMessage of a response's Status. The first value
// is the top-level StatusCode, absent when the response has none.
type Status = { codes: (string | undefined)[]; message?: string };

const statusCodeError = ({ codes, message }: Status): SAMLStatusError | undefined => {
  const [top] = codes;
  const status = top ? top.split(':').pop() : undefined;

  if (top && status && status !== 'Success') {
    return new SAMLStatusError(codes as string[], message);
  }
  return undefined;
};

// The one element child of an xmlToJs value, as onlyChild reads one from a document.
const onlyChildOf = (value: XmlValue | undefined, name: string): XmlValue | undefined => {
  if (value === undefined || typeof value === 'string' || Array.isArray(value)) {
    return undefined;
  }
  const child = value[name];
  return Array.isArray(child) ? undefined : child;
};

const textOf = (value: XmlValue | undefined): string | undefined => {
  if (typeof value === 'string') {
    return value;
  }
  const text = onlyChildOf(value, '_');
  return typeof text === 'string' ? text : undefined;
};

const valueOf = (statusCode: XmlValue | undefined): string | undefined =>
  getAttribute<string | undefined>(onlyChildOf(statusCode, '@'), 'Value');

// Returns an error for a top-level StatusCode other than Success, or undefined
// when the status is Success or absent.
const getStatusCodeErrorOf = (responseObj: XmlNode | null): SAMLStatusError | undefined => {
  const status = onlyChildOf(onlyChildOf(responseObj ?? undefined, 'Response'), 'Status');
  const codes = [valueOf(onlyChildOf(status, 'StatusCode'))];
  for (
    let code = onlyChildOf(onlyChildOf(status, 'StatusCode'), 'StatusCode');
    codes.length < MAX_STATUS_CODES && valueOf(code) !== undefined;
    code = onlyChildOf(code, 'StatusCode')
  ) {
    codes.push(valueOf(code));
  }
  return statusCodeError({ codes, message: textOf(onlyChildOf(status, 'StatusMessage')) });
};

// getStatusCodeErrorOf for the document parsed from `xml`, read as xmlToJs would: xmlToJs refuses a bare
// ampersand that the parser lets through, and does not descend into a child element that is not alone.
const getStatusCodeError = (document: Document, xml: string): SAMLStatusError | undefined => {
  if (hasBareAmpersand(xml)) {
    const error = new WrapError('An error occurred trying to parse XML assertion.');
    error.inner = new Error('Invalid XML.');
    throw error;
  }
  const root = document.documentElement ?? undefined;
  const response = root && stripPrefix(root.tagName) === 'Response' ? root : undefined;
  const status = onlyChild(response, 'Status');
  const valueOfElement = (statusCode: Element | undefined) =>
    statusCode?.hasAttribute('Value') ? (statusCode.getAttribute('Value') ?? undefined) : undefined;

  const statusCode = onlyChild(status, 'StatusCode');
  const codes = [valueOfElement(statusCode)];
  for (
    let code = onlyChild(statusCode, 'StatusCode');
    codes.length < MAX_STATUS_CODES && valueOfElement(code) !== undefined;
    code = onlyChild(code, 'StatusCode')
  ) {
    codes.push(valueOfElement(code));
  }
  return statusCodeError({ codes, message: textOfElement(onlyChild(status, 'StatusMessage')) });
};

// The element's own text and CDATA, joined, as xmlToJs gives it.
const textOfElement = (element: Element | undefined): string | undefined => {
  let text = '';
  for (let node = element?.firstChild; node; node = node.nextSibling) {
    if (node.nodeType === 3 || node.nodeType === 4) {
      text += node.nodeValue ?? '';
    }
  }
  return element ? text : undefined;
};

/*
  assertionObj: the signed content: a whole SAML Response, a lone Assertion,
  or a whole WS-Trust RequestSecurityTokenResponse (ADFS over WS-Federation).
  Only signed content is read here, never an unsigned wrapper around a signed
  Assertion.
 */
function parseResponseAndVersion(assertionObj: XmlNode | null) {
  const root = assertionObj || {};
  let assertion: XmlValue | undefined =
    getAttribute<XmlValue | undefined>(root, 'Assertion') ||
    getAttribute<XmlValue | undefined>(root, 'Response.Assertion') ||
    getAttribute<XmlValue | undefined>(root, 'RequestSecurityTokenResponse.RequestedSecurityToken.Assertion');
  // if we have an array of assertions then pick first element
  if (Array.isArray(assertion) && assertion[0]) {
    assertion = assertion[0];
  }

  if (!assertion) {
    throw new Error('Invalid assertion.');
  }

  // Only an element can carry Version; text or a list never does.
  if (typeof assertion !== 'object' || Array.isArray(assertion) || !getVersion(assertion)) {
    throw new Error('SAML Assertion version not supported.');
  }

  // Derive InResponseTo only from signed content so it cannot be forged by
  // tampering with the unsigned <Response> wrapper. When the whole Response is
  // signed, `assertionObj` is the Response subtree and Response/@InResponseTo is
  // trustworthy. In the common assertion-only-signed case, fall back to the
  // bearer SubjectConfirmationData/@InResponseTo, which is inside the signed
  // assertion. The unsigned wrapper around a signed Assertion is never read.
  const signedResponseInResponseTo = root.Response ? saml20.getInResponseTo(root) : undefined;
  const inResponseTo: string | undefined =
    signedResponseInResponseTo || saml20.getSubjectConfirmationInResponseTo(assertion);

  // Same rule for where the message was addressed: Response/@Destination is
  // only used when the whole Response is signed. The bearer Recipients are read
  // from the signed assertion by validateRecipient.
  const signedDestination: string | undefined = root.Response ? saml20.getDestination(root) : undefined;

  return { assertion, signed: { inResponseTo, signedDestination } };
}

function parseAttributes(assertion: XmlNode): SAMLProfile {
  try {
    return saml20.parse(assertion);
  } catch (e) {
    const error = new WrapError('An error occurred trying to parse assertion.');
    error.inner = e as Error;
    throw error;
  }
}

const flattenedArray = (arr: string[]) => {
  const escArr = arr.map((val) => {
    return val.replace(/,/g, '%2C');
  });
  return [escArr.join(',')];
};

const nameFormat = (attributeName: string) => {
  if (nameFormatUri.includes(attributeName)) {
    return 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri';
  }

  return 'urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified';
};
// Create SAML Response and sign it
const createSAMLResponse = async ({
  audience,
  issuer,
  acsUrl,
  claims,
  requestId,
  privateKey,
  publicKey,
  flattenArray = false,
  ttlInMinutes,
  sessionIndex,
  postQuantum,
  rsaDigest,
  minRsaKeyBits,
}: {
  audience: string;
  issuer: string;
  acsUrl: string;
  // oxlint-disable-next-line typescript/no-explicit-any -- caller-defined claim values
  claims: Record<string, any>;
  requestId: string;
  privateKey: string;
  publicKey: string;
  flattenArray?: boolean;
  ttlInMinutes?: number;
  // The AuthnStatement SessionIndex, which an SP sends back in its LogoutRequest
  // to name the session to end. Defaults to requestId.
  sessionIndex?: string;
  // An ML-DSA key and certificate to add a hybrid signature to the Response.
  postQuantum?: HybridSigningKeys['postQuantum'];
  // The hash an RSA privateKey signs with, and the smallest RSA key to sign
  // with, as for sign(). Both signatures, and the classical half of a hybrid
  // one, follow them.
} & SigningKeyOptions): Promise<string> => {
  const clockSkewToleranceMinutes = 5;
  const authDate = new Date();
  const authTimestamp = authDate.toISOString();

  authDate.setMinutes(authDate.getMinutes() - clockSkewToleranceMinutes);
  const notBefore = authDate.toISOString();

  authDate.setMinutes(authDate.getMinutes() + clockSkewToleranceMinutes + (ttlInMinutes || 10));
  const notAfter = authDate.toISOString();

  const nodes = {
    'samlp:Response': {
      '@Destination': acsUrl,
      '@ID': generateId(),
      '@InResponseTo': requestId,
      '@IssueInstant': authTimestamp,
      '@Version': '2.0',
      '@xmlns:samlp': PROTOCOL_NS,
      'saml:Issuer': {
        '@Format': 'urn:oasis:names:tc:SAML:2.0:nameid-format:entity',
        '@xmlns:saml': ASSERTION_NS,
        '#text': issuer,
      },
      'samlp:Status': {
        '@xmlns:samlp': PROTOCOL_NS,
        'samlp:StatusCode': {
          '@Value': 'urn:oasis:names:tc:SAML:2.0:status:Success',
        },
      },
      'saml:Assertion': {
        '@ID': generateId(),
        '@IssueInstant': authTimestamp,
        '@Version': '2.0',
        '@xmlns:saml': ASSERTION_NS,
        '@xmlns:xs': XML_SCHEMA_NS,
        'saml:Issuer': {
          '@Format': 'urn:oasis:names:tc:SAML:2.0:nameid-format:entity',
          '@xmlns:saml': ASSERTION_NS,
          '#text': issuer,
        },
        'saml:Subject': {
          '@xmlns:saml': ASSERTION_NS,
          'saml:NameID': {
            '@Format': 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
            '#text': claims.email,
          },
          'saml:SubjectConfirmation': {
            '@Method': 'urn:oasis:names:tc:SAML:2.0:cm:bearer',
            'saml:SubjectConfirmationData': {
              '@InResponseTo': requestId,
              '@NotOnOrAfter': notAfter,
              '@Recipient': acsUrl,
            },
          },
        },
        'saml:Conditions': {
          '@NotBefore': notBefore,
          '@NotOnOrAfter': notAfter,
          '@xmlns:saml': ASSERTION_NS,
          'saml:AudienceRestriction': {
            'saml:Audience': {
              '#text': audience,
            },
          },
        },
        'saml:AuthnStatement': {
          '@AuthnInstant': authTimestamp,
          '@SessionIndex': sessionIndex || requestId,
          '@xmlns:saml': ASSERTION_NS,
          'saml:AuthnContext': {
            'saml:AuthnContextClassRef': {
              '#text': 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport',
            },
          },
        },
        'saml:AttributeStatement': {
          '@xmlns:saml': ASSERTION_NS,
          'saml:Attribute': Object.keys(claims.raw || []).map((attributeName) => {
            const attributeValue = claims.raw[attributeName];
            const attributeValueArray = Array.isArray(attributeValue)
              ? flattenArray
                ? flattenedArray(attributeValue)
                : attributeValue
              : [attributeValue];

            return {
              '@Name': attributeName,
              '@NameFormat': nameFormat(attributeName),
              'saml:AttributeValue': attributeValueArray.map((value) => {
                return {
                  '@xmlns:xs': XML_SCHEMA_NS,
                  '@xmlns:xsi': XML_SCHEMA_INSTANCE_NS,
                  '@xsi:type': 'xs:string',
                  '#text': value,
                };
              }),
            };
          }),
        },
      },
    },
  };

  const xml = buildXml(nodes, { encoding: 'UTF-8' });

  const signingOptions: SigningKeyOptions = { rsaDigest, minRsaKeyBits };
  const signedAssertionXml = sign(
    xml,
    privateKey,
    publicKey,
    '//*[local-name(.)="Assertion"]',
    signingOptions
  );

  if (postQuantum) {
    return signHybridResponse(signedAssertionXml, {
      classical: { privateKey, publicKey, ...signingOptions },
      postQuantum,
    });
  }

  return sign(
    signedAssertionXml,
    privateKey,
    publicKey,
    `/*[local-name(.)="Response" and namespace-uri(.)="${PROTOCOL_NS}"]`,
    signingOptions
  );
};

export { createSAMLResponse, validate, parseIssuer, parseResponse, WrapError };
