import { SignedXml } from 'xml-crypto';
import { select } from 'xpath';
import { parseFromString, thumbprint } from './utils';
import { certToPEM } from './cert';
import { PROTOCOL_NS, XMLDSIG_NS } from './constants';
import {
  MAX_SIGNATURE_CONTEXT_OCTETS,
  registerAlgorithms,
  signatureContextOption,
  SIGNATURE_CONTEXT_ALGORITHMS,
  XMLDSIG_MORE_2026_NS,
} from './algorithms';

/**
 * Optional constraints applied while verifying an XML signature.
 *
 * When an allowlist is provided, only the listed algorithm URIs are accepted
 * for that role; a document signed (or digested) with anything else is
 * rejected. When an allowlist is omitted, the permissive defaults from
 * xml-crypto apply (which currently include SHA-1), so existing callers are
 * unaffected.
 *
 * An empty allowlist, or one that names only algorithms xml-crypto does not
 * implement, accepts nothing.
 */
export interface ValidateSignatureOptions {
  /**
   * Accepted `SignatureMethod` algorithm URIs, e.g.
   * `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`.
   */
  allowedSignatureAlgorithms?: string[];
  /**
   * Accepted `DigestMethod` algorithm URIs, e.g.
   * `http://www.w3.org/2001/04/xmlenc#sha256`.
   */
  allowedHashAlgorithms?: string[];
  /**
   * Maximum number of `Reference` elements accepted in the signature's
   * `SignedInfo`. Defaults to {@link DEFAULT_MAX_SIGNATURE_REFERENCES}. A SAML
   * Response or Assertion signature carries exactly one; the ceiling exists
   * because xml-crypto canonicalizes every Reference (a deep clone of the
   * referenced node, the whole document for `URI=""`) before it verifies
   * `SignatureValue`, so an unbounded, attacker-supplied list costs quadratic
   * CPU before any key is consulted (CWE-407).
   */
  maxSignatureReferences?: number;
  /**
   * The context ML-DSA signatures are verified with: a UTF-8 string or bytes,
   * at most 255 octets. When given, a `SignatureContext` carried in the
   * signature must match it, and may be absent only if it is empty. When
   * omitted, the carried `SignatureContext` is used, or the empty context when
   * there is none.
   */
  signatureContext?: string | Buffer;
}

/**
 * Default ceiling on `SignedInfo/Reference` elements. Generous next to the
 * single Reference a SAML signature carries, while bounding the pre-verification
 * work to a trivial amount.
 */
export const DEFAULT_MAX_SIGNATURE_REFERENCES = 16;

const isMultiCert = (cert: string) => {
  return cert.indexOf(',') !== -1;
};

// Keep only the entries of an xml-crypto algorithm registry that are named in
// the allowlist. Any lookup for an algorithm outside the result makes
// xml-crypto throw "<kind> algorithm '<uri>' is not supported", so nothing
// outside the allowlist can verify.
const restrictRegistry = <T extends Record<string, unknown>>(registry: T, allowed: string[]): T => {
  const restricted = {} as T;
  for (const uri of allowed) {
    if (Object.prototype.hasOwnProperty.call(registry, uri)) {
      restricted[uri as keyof T] = registry[uri as keyof T];
    }
  }
  return restricted;
};

// Narrow the algorithm registries on a SignedXml instance according to the
// options. The instance is shared by every verification attempt (including
// the multi-certificate loop), so narrowing it once after construction is
// sufficient.
const applyAlgorithmAllowlists = (signed: SignedXml, options?: ValidateSignatureOptions) => {
  if (!options) {
    return;
  }
  if (options.allowedSignatureAlgorithms !== undefined) {
    signed.SignatureAlgorithms = restrictRegistry(
      signed.SignatureAlgorithms,
      options.allowedSignatureAlgorithms
    );
  }
  if (options.allowedHashAlgorithms !== undefined) {
    signed.HashAlgorithms = restrictRegistry(signed.HashAlgorithms, options.allowedHashAlgorithms);
  }
};

// Fail early, with a specific error, when the document declares an algorithm
// outside the allowlists. The narrowed registries above are the actual
// enforcement; this only turns the generic "not supported" (which the
// multi-certificate loop would otherwise swallow) into a clear message.
const assertAllowedAlgorithms = (signed: SignedXml, signature: Node, options?: ValidateSignatureOptions) => {
  if (!options) {
    return;
  }
  if (options.allowedSignatureAlgorithms !== undefined) {
    const signatureAlgorithm = signed.signatureAlgorithm;
    if (!signatureAlgorithm || !signed.SignatureAlgorithms[signatureAlgorithm]) {
      throw new Error(`invalid signature: signature algorithm '${signatureAlgorithm}' is not allowed`);
    }
  }
  if (options.allowedHashAlgorithms !== undefined) {
    // Only SignedInfo's direct Reference children are validated by xml-crypto,
    // so only those DigestMethods are checked here. Scanning the whole
    // Signature subtree would let an unsigned ds:Object/Manifest carrying a
    // disallowed DigestMethod reject an otherwise valid document.
    const digestMethods = select(
      "./*[local-name(.)='SignedInfo']/*[local-name(.)='Reference']/*[local-name(.)='DigestMethod']/@Algorithm",
      signature
    ) as Attr[];
    if (digestMethods.length === 0) {
      throw new Error('invalid signature: no DigestMethod found in signature');
    }
    for (const digestMethod of digestMethods) {
      if (!signed.HashAlgorithms[digestMethod.value]) {
        throw new Error(`invalid signature: digest algorithm '${digestMethod.value}' is not allowed`);
      }
    }
  }
};

const ELEMENT_NODE = 1;

const childElements = (node: Node, localName: string): Element[] => {
  const matches: Element[] = [];
  for (let child = node.firstChild; child; child = child.nextSibling) {
    if (child.nodeType === ELEMENT_NODE && (child as Element).localName === localName) {
      matches.push(child as Element);
    }
  }
  return matches;
};

// The context to verify with, following draft-eastlake-rfc9231bis-xmlsec-uris,
// section 3.3.17: the application's context when it supplies one, which a
// SignatureContext must then match and may only omit when that context is
// empty; otherwise the SignatureContext content, or the empty context.
const signatureContextFor = (signature: Node, expected: Buffer | undefined): Buffer => {
  const methods = childElements(signature, 'SignedInfo').flatMap((signedInfo) =>
    childElements(signedInfo, 'SignatureMethod')
  );
  const contexts = methods.flatMap((method) =>
    childElements(method, 'SignatureContext')
      .filter((element) => element.namespaceURI === XMLDSIG_MORE_2026_NS)
      .map((element) => ({ element, algorithm: method.getAttribute('Algorithm') ?? '' }))
  );
  if (contexts.length > 1) {
    throw new Error('invalid signature: more than one SignatureContext');
  }
  if (contexts.length === 0) {
    const takesContext = methods.some((method) =>
      SIGNATURE_CONTEXT_ALGORITHMS.includes(method.getAttribute('Algorithm') ?? '')
    );
    if (expected && expected.length > 0 && takesContext) {
      throw new Error('invalid signature: SignatureContext is missing');
    }
    return expected ?? Buffer.alloc(0);
  }
  const [{ element, algorithm }] = contexts;
  if (!SIGNATURE_CONTEXT_ALGORITHMS.includes(algorithm)) {
    throw new Error(`invalid signature: SignatureContext is not allowed with '${algorithm}'`);
  }
  const encoded = (element.textContent ?? '').replace(/\s/g, '');
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
    throw new Error('invalid signature: SignatureContext is not valid base64');
  }
  const carried = Buffer.from(encoded, 'base64');
  if (carried.length > MAX_SIGNATURE_CONTEXT_OCTETS) {
    throw new Error(
      `invalid signature: SignatureContext is longer than ${MAX_SIGNATURE_CONTEXT_OCTETS} octets`
    );
  }
  if (expected && !carried.equals(expected)) {
    throw new Error('invalid signature: SignatureContext does not match the expected context');
  }
  return carried;
};

// Count the Reference children of the signature's SignedInfo children by
// walking the DOM. Equivalent to the XPath
// "./*[local-name(.)='SignedInfo']/*[local-name(.)='Reference']", but linear:
// that XPath takes quadratic time in the number of References in the xpath
// library (about 14 s for 4000), which turned this guard into the very
// CPU cost it exists to prevent.
const countSignedInfoReferences = (signature: Node): number =>
  childElements(signature, 'SignedInfo').reduce(
    (total, signedInfo) => total + childElements(signedInfo, 'Reference').length,
    0
  );

// Refuse a signature whose SignedInfo lists more References than the ceiling.
// Runs before loadSignature/checkSignature, so it costs one XPath count and
// nothing gets canonicalized. Only SignedInfo's direct Reference children are
// counted: that is exactly the set xml-crypto iterates, so a Manifest inside an
// unsigned ds:Object neither inflates the count nor gets a document rejected.
const assertBoundedReferences = (signature: Node, options?: ValidateSignatureOptions) => {
  const max = options?.maxSignatureReferences ?? DEFAULT_MAX_SIGNATURE_REFERENCES;
  // `count > NaN` and `count > Infinity` are both false, so a malformed
  // ceiling would silently switch the guard off. Refuse it instead.
  if (typeof max !== 'number' || !Number.isInteger(max) || max < 0) {
    throw new TypeError(`maxSignatureReferences must be a non-negative integer, got ${String(max)}`);
  }
  const count = countSignedInfoReferences(signature);
  if (count > max) {
    throw new Error(`invalid signature: SignedInfo declares ${count} References; at most ${max} are allowed`);
  }
};

// A Signature inside samlp:Extensions, such as the post-quantum half of a
// hybrid signature, is not the message's own and is never selected.
const insideExtensions = (node: Node): boolean => {
  for (let ancestor = node.parentNode; ancestor; ancestor = ancestor.parentNode) {
    const element = ancestor as Element;
    if (
      ancestor.nodeType === ELEMENT_NODE &&
      element.localName === 'Extensions' &&
      element.namespaceURI === PROTOCOL_NS
    ) {
      return true;
    }
  }
  return false;
};

const ROOT_SIGNATURE = `/*/*[local-name(.)='Signature' and namespace-uri(.)='${XMLDSIG_NS}']`;

const hasValidSignature = (
  xml: string,
  cert: string | null | undefined,
  certThumbprint: string | null | undefined,
  options?: ValidateSignatureOptions,
  rootSignatureOnly = false,
  parsed?: Document
): string | null => {
  const doc = parsed ?? parseFromString(xml);
  const selectSignature = (expression: string) =>
    // @ts-expect-error missing Node properties are not needed
    (select(expression, doc!) as Node[]).find((node) => !insideExtensions(node));
  let signature = rootSignatureOnly
    ? selectSignature(ROOT_SIGNATURE)
    : selectSignature(`/*/*/*[local-name(.)='Signature' and namespace-uri(.)='${XMLDSIG_NS}']`) ||
      selectSignature(ROOT_SIGNATURE) ||
      selectSignature(`/*/*/*/*[local-name(.)='Signature' and namespace-uri(.)='${XMLDSIG_NS}']`);

  if (!signature && !rootSignatureOnly) {
    signature = selectSignature("//*[local-name(.)='Signature']");
  }

  if (!signature) {
    // Without this, xml-crypto's loadSignature(undefined) fails with a raw
    // "Cannot read properties of undefined" TypeError.
    throw new Error('invalid signature: no Signature element found');
  }

  const signed = new SignedXml({
    idAttribute: 'AssertionID',
  });

  const context = signatureContextFor(signature, signatureContextOption(options?.signatureContext));
  registerAlgorithms(signed, { context: context.length > 0 ? context : undefined });
  applyAlgorithmAllowlists(signed, options);

  assertBoundedReferences(signature, options);

  signed.loadSignature(signature);

  assertAllowedAlgorithms(signed, signature, options);

  let valid;
  // Check if cert contains multiple
  // Load each cert and run checkSignature

  // Case A: Use cert(s) i.e. do not use fingerprint
  if (cert && isMultiCert(cert)) {
    const _certs = cert.split(',');
    for (const _cert of _certs) {
      signed.getCertFromKeyInfo = () => {
        return certToPEM(_cert);
      };
      try {
        valid = signed.checkSignature(xml);
      } catch {
        //noop
      }
      if (valid) {
        break;
      }
    }
    // A digest mismatch returns null, as with a single certificate, so validate() can retry the encrypted XML.
    if (valid === undefined) {
      throw new Error('invalid signature: Failed to verify signature against all the certificates provided.');
    }
  } else {
    signed.getCertFromKeyInfo = function getKey(keyInfo) {
      // Case B: use a certificate embedded in this signature's KeyInfo, but
      // only one whose thumbprint is trusted.
      if (certThumbprint) {
        if (!keyInfo) {
          return null;
        }
        // Look only inside the KeyInfo of the signature being verified. The
        // first X509Certificate anywhere in the document may belong to another
        // signature or to unsigned content.
        const embeddedCerts = (keyInfo as Element).getElementsByTagNameNS(XMLDSIG_NS, 'X509Certificate');
        const thumbprints = certThumbprint.split(',');
        for (let i = 0; i < embeddedCerts.length; i++) {
          const base64cer = (embeddedCerts[i].textContent || '').trim();
          if (base64cer && thumbprints.includes(thumbprint(base64cer))) {
            return certToPEM(base64cer);
          }
        }
        return null;
      }
      // Case A: use the pre-configured trusted certificate
      return cert ? certToPEM(cert) : null;
    };

    valid = signed.checkSignature(xml);
  }

  if (valid && signed.getSignedReferences().length > 0) {
    return signed.getSignedReferences()[0];
  }
  return null;
};

// Returns null when the signature does not verify, and throws when the
// document cannot be checked at all; validate() retries only on null.
// `parsed` is xml already parsed. It is used only when sanitizeXML leaves xml as it is, and is only read.
const verifySignature = (
  xml: string,
  cert: string | null | undefined,
  certThumbprint: string | null | undefined,
  options?: ValidateSignatureOptions,
  parsed?: Document
): string | null => {
  if (cert && certThumbprint) {
    throw new Error('You should provide either cert or certThumbprint, not both');
  }

  const sanitized = sanitizeXML(xml);

  return hasValidSignature(
    sanitized,
    cert,
    certThumbprint,
    options,
    false,
    sanitized === xml ? parsed : undefined
  );
};

// verifySignature for the signature that is a child of the root element,
// whichever other signatures the document holds.
const verifyRootSignature = (
  xml: string,
  cert: string | null | undefined,
  certThumbprint: string | null | undefined,
  options?: ValidateSignatureOptions
): string | null => hasValidSignature(sanitizeXML(xml), cert, certThumbprint, options, true);

// Returns the signed XML, which is what callers must read from; throws when
// the signature does not verify.
const validateSignature = (
  xml: string,
  cert: string | null | undefined,
  certThumbprint: string | null | undefined,
  options?: ValidateSignatureOptions
): string => {
  const signedXml = verifySignature(xml, cert, certThumbprint, options);
  if (!signedXml) {
    throw new Error('invalid signature: the signature does not verify');
  }
  return signedXml;
};

const sanitizeXML = (xml: string) => {
  return xml.replace(/&#x(d|D);/gi, '');
};

export {
  validateSignature,
  verifySignature,
  verifyRootSignature,
  sanitizeXML,
  childElements,
  signatureContextFor,
};
