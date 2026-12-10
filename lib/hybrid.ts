import { SignedXml } from 'xml-crypto';
import type { CanonicalizationOrTransformationAlgorithm } from 'xml-crypto';
import { XMLSerializer } from '@xmldom/xmldom';
import {
  DIGEST_URIS,
  registerAlgorithms,
  signatureContextOption,
  signingAlgorithmFor,
  signingContext,
  SIGNATURE_CONTEXT_ALGORITHMS,
} from './algorithms';
import type { SigningKeyOptions } from './algorithms';
import { certToPEM, PubKeyInfo } from './cert';
import { ASSERTION_NS, PROTOCOL_NS, XMLDSIG_NS } from './constants';
import { sign, writeSignatureContext } from './sign';
import { parseFromString } from './utils';
import { childElements, sanitizeXML, signatureContextFor } from './validateSignature';

export const FILTER2_NS = 'http://www.w3.org/2002/06/xmldsig-filter2';

// The one expression the hybrid profile accepts: every ds:Signature child of
// the root, which is where the classical signature goes. It binds no prefix,
// so exclusive C14N of SignedInfo cannot drop a namespace it depends on.
export const HYBRID_FILTER_XPATH = `/*/*[local-name()='Signature' and namespace-uri()='${XMLDSIG_NS}']`;

const ENVELOPED_SIGNATURE = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
const EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const TRANSFORMS = [ENVELOPED_SIGNATURE, FILTER2_NS, EXC_C14N];
const EXTENSIONS_XPATH = `/*/*[local-name(.)="Extensions" and namespace-uri(.)="${PROTOCOL_NS}"]`;
const RESPONSE_XPATH = `/*[local-name(.)="Response" and namespace-uri(.)="${PROTOCOL_NS}"]`;
// The attributes xml-crypto resolves a Reference URI against.
const ID_ATTRIBUTES = ['ID', 'Id', 'id', 'AssertionID'];
const DEFAULT_HASH_ALGORITHMS = [DIGEST_URIS.sha256, DIGEST_URIS.sha384, DIGEST_URIS.sha512];

const ELEMENT_NODE = 1;

const isElement = (node: Node, namespace: string, localName: string): node is Element =>
  node.nodeType === ELEMENT_NODE &&
  (node as Element).namespaceURI === namespace &&
  (node as Element).localName === localName;

const elementChildren = (node: Node): Element[] =>
  Array.from(node.childNodes).filter((child): child is Element => child.nodeType === ELEMENT_NODE);

/**
 * The Filter 2.0 transform with {@link HYBRID_FILTER_XPATH} as a subtract
 * filter, applied to the Response the Reference points to. The verifier checks
 * that the Transform carries exactly that filter before this runs.
 */
export class RootSignaturesFilter implements CanonicalizationOrTransformationAlgorithm {
  includeComments = false;

  process(node: Node): Node {
    for (const child of Array.from(node.childNodes)) {
      if (isElement(child, XMLDSIG_NS, 'Signature')) {
        node.removeChild(child);
      }
    }
    return node;
  }

  getAlgorithmName() {
    return FILTER2_NS;
  }
}

export interface HybridSigningKeys {
  /**
   * The key and certificate of the root signature, which every verifier
   * checks. `rsaDigest` and `minRsaKeyBits` are as for `sign()`.
   */
  classical: { privateKey: string; publicKey: string } & SigningKeyOptions;
  /** An ML-DSA key and certificate. `signatureContext` is as for `sign()`. */
  postQuantum: { privateKey: string; publicKey: string; signatureContext?: string | Buffer };
}

// xml-crypto writes a Transform with only its Algorithm, so the filter's XPath
// element is added to the SignedInfo it builds, before that SignedInfo is
// canonicalized and signed.
const writeXPathFilter = (sig: SignedXml) => {
  const internals = sig as unknown as {
    addAllReferences: (doc: Document, signature: Element, ...rest: unknown[]) => void;
  };
  const addAllReferences = internals.addAllReferences.bind(sig);
  internals.addAllReferences = (doc, signature, ...rest) => {
    addAllReferences(doc, signature, ...rest);
    const filters = Array.from(signature.getElementsByTagNameNS(XMLDSIG_NS, 'Transform')).filter(
      (transform) => transform.getAttribute('Algorithm') === FILTER2_NS
    );
    if (filters.length !== 1) {
      throw new Error('Unable to write the XPath filter: Transform not found');
    }
    const xpath = doc.createElementNS(FILTER2_NS, 'dsig-xpath:XPath');
    xpath.setAttribute('Filter', 'subtract');
    xpath.appendChild(doc.createTextNode(HYBRID_FILTER_XPATH));
    filters[0].appendChild(xpath);
  };
};

/**
 * Sign a `samlp:Response` with a classical and an ML-DSA signature, as the
 * "separate hybrid" construction of Müller and Oupický (PoPETs 2024(4),
 * sections 5.2.2 and 7.2.2): the ML-DSA signature goes in `samlp:Extensions`
 * and covers the Response without its root signatures; the classical signature
 * is then made over everything, the ML-DSA signature included.
 *
 * The Response must have an ID and an Issuer and must not be signed yet. Sign
 * the Assertion, if it is to be signed, before calling this.
 */
const signHybridResponse = (xml: string, keys: HybridSigningKeys): string => {
  if (!xml) {
    throw new Error('Please specify xml');
  }
  const doc = parseFromString(xml) as unknown as Document;
  const root = doc.documentElement;
  if (!root || !isElement(root, PROTOCOL_NS, 'Response')) {
    throw new Error('signHybridResponse signs only a samlp:Response');
  }
  if (!root.getAttribute('ID')) {
    throw new Error('The Response has no ID');
  }
  const children = elementChildren(root);
  const issuer = children.find((child) => isElement(child, ASSERTION_NS, 'Issuer'));
  if (!issuer) {
    throw new Error('The Response has no Issuer');
  }
  if (children.some((child) => isElement(child, XMLDSIG_NS, 'Signature'))) {
    throw new Error('The Response is already signed');
  }
  const extensions = children.filter((child) => isElement(child, PROTOCOL_NS, 'Extensions'));
  if (extensions.length > 1) {
    throw new Error('The Response has more than one samlp:Extensions');
  }
  if (extensions.length === 1 && extensions[0].getElementsByTagNameNS(XMLDSIG_NS, 'Signature').length > 0) {
    throw new Error('samlp:Extensions already holds a Signature');
  }

  const { privateKey: classicalKey, publicKey: classicalCert, ...classicalOptions } = keys.classical;
  const { privateKey, publicKey, signatureContext } = keys.postQuantum;
  const { signatureAlgorithm, digestAlgorithm } = signingAlgorithmFor(privateKey);
  if (!SIGNATURE_CONTEXT_ALGORITHMS.includes(signatureAlgorithm)) {
    throw new Error('postQuantum.privateKey must be an ML-DSA key');
  }
  if (
    SIGNATURE_CONTEXT_ALGORITHMS.includes(
      signingAlgorithmFor(classicalKey, classicalOptions).signatureAlgorithm
    )
  ) {
    throw new Error('classical.privateKey must not be an ML-DSA key');
  }
  const context = signingContext(signatureAlgorithm, signatureContext);

  if (extensions.length === 0) {
    const qualified = root.prefix ? `${root.prefix}:Extensions` : 'Extensions';
    root.insertBefore(doc.createElementNS(PROTOCOL_NS, qualified), issuer.nextSibling);
  }

  const sig = new SignedXml({
    privateKey,
    signatureAlgorithm,
    idAttribute: 'ID',
    getKeyInfoContent: PubKeyInfo(publicKey),
    canonicalizationAlgorithm: EXC_C14N,
  });
  registerAlgorithms(sig, { context });
  if (context) {
    writeSignatureContext(sig, signatureAlgorithm, context);
  }
  sig.CanonicalizationAlgorithms[FILTER2_NS] = RootSignaturesFilter;
  writeXPathFilter(sig);
  sig.addReference({ xpath: '/*', transforms: TRANSFORMS, digestAlgorithm });
  // xmldom writes a carriage return in text as is, and reparsing would turn it
  // into a line feed, breaking a signature over that text.
  const unsigned = new XMLSerializer()
    .serializeToString(doc as unknown as Parameters<XMLSerializer['serializeToString']>[0])
    .replace(/\r/g, '&#xD;');
  sig.computeSignature(unsigned, {
    location: { reference: EXTENSIONS_XPATH, action: 'append' },
  });

  return sign(sig.getSignedXml(), classicalKey, classicalCert, RESPONSE_XPATH, classicalOptions);
};

/**
 * How `validate()` checks the ML-DSA signature of a hybrid Response.
 */
export interface PostQuantumOptions {
  /**
   * Trusted ML-DSA certificate(s): base64 DER or PEM, comma-separated. The
   * certificate in the signature's KeyInfo is never used.
   */
  publicKey: string;
  /** Reject a Response that has no ML-DSA signature. */
  required?: boolean;
  /** Accepted `SignatureMethod` URIs. Defaults to ML-DSA-44, -65 and -87. */
  allowedSignatureAlgorithms?: string[];
  /** Accepted `DigestMethod` URIs. Defaults to SHA-256, SHA-384 and SHA-512. */
  allowedHashAlgorithms?: string[];
  /** As for `validateSignature()`. */
  signatureContext?: string | Buffer;
}

// Returns the element children when they are exactly `names`, in the XMLDSig
// namespace and in that order; throws `message` otherwise.
const exactChildren = (element: Element, names: string[], message: string): Element[] => {
  const children = elementChildren(element);
  if (
    children.length !== names.length ||
    children.some((child, index) => !isElement(child, XMLDSIG_NS, names[index]))
  ) {
    throw new Error(message);
  }
  return children;
};

// The signature must have exactly the shape signHybridResponse writes, so that
// the fixed RootSignaturesFilter computes what the signer declared, and so
// that xml-crypto, which takes the first SignatureMethod or
// CanonicalizationMethod anywhere in the Signature, reads the checked ones.
const assertHybridShape = (
  signature: Element,
  root: Element,
  allowedSignatureAlgorithms: string[],
  allowedHashAlgorithms: string[]
) => {
  const withKeyInfo = elementChildren(signature).length === 3;
  const [signedInfo] = exactChildren(
    signature,
    withKeyInfo ? ['SignedInfo', 'SignatureValue', 'KeyInfo'] : ['SignedInfo', 'SignatureValue'],
    'unexpected Signature content'
  );
  if (childElements(signedInfo, 'Reference').length !== 1) {
    throw new Error('SignedInfo must hold exactly one Reference');
  }
  const [canonicalization, signatureMethod, reference] = exactChildren(
    signedInfo,
    ['CanonicalizationMethod', 'SignatureMethod', 'Reference'],
    'unexpected SignedInfo content'
  );
  if (
    canonicalization.getAttribute('Algorithm') !== EXC_C14N ||
    elementChildren(canonicalization).length > 0
  ) {
    throw new Error('CanonicalizationMethod must be exclusive C14N');
  }
  const signatureAlgorithm = signatureMethod.getAttribute('Algorithm') ?? '';
  if (
    !SIGNATURE_CONTEXT_ALGORITHMS.includes(signatureAlgorithm) ||
    !allowedSignatureAlgorithms.includes(signatureAlgorithm)
  ) {
    throw new Error(`signature algorithm '${signatureAlgorithm}' is not allowed`);
  }
  const id = root.getAttribute('ID');
  if (!id || reference.getAttribute('URI') !== `#${id}`) {
    throw new Error('the Reference must point to the Response');
  }
  const [transformsElement, digestMethod] = exactChildren(
    reference,
    ['Transforms', 'DigestMethod', 'DigestValue'],
    'unexpected Reference content'
  );
  const transforms = exactChildren(
    transformsElement,
    TRANSFORMS.map(() => 'Transform'),
    'unexpected Transforms'
  );
  if (
    transforms.some((transform, index) => transform.getAttribute('Algorithm') !== TRANSFORMS[index]) ||
    elementChildren(transforms[0]).length > 0 ||
    elementChildren(transforms[2]).length > 0
  ) {
    throw new Error('unexpected Transforms');
  }
  const filters = elementChildren(transforms[1]);
  if (
    filters.length !== 1 ||
    !isElement(filters[0], FILTER2_NS, 'XPath') ||
    filters[0].getAttribute('Filter') !== 'subtract' ||
    elementChildren(filters[0]).length > 0 ||
    (filters[0].textContent ?? '').trim() !== HYBRID_FILTER_XPATH
  ) {
    throw new Error('unexpected XPath filter');
  }
  const digestAlgorithm = digestMethod.getAttribute('Algorithm') ?? '';
  if (!allowedHashAlgorithms.includes(digestAlgorithm)) {
    throw new Error(`digest algorithm '${digestAlgorithm}' is not allowed`);
  }
};

// The ML-DSA digest leaves out the root signatures and the ML-DSA signature
// itself. A Reference could still point into them, at content only the
// classical signature covers, so none of them may hold an element with an ID.
const assertNoIdsOutsideDigest = (excluded: Element[]) => {
  for (const signature of excluded) {
    for (const element of [signature, ...Array.from(signature.getElementsByTagName('*'))]) {
      if (Array.from(element.attributes).some((attribute) => ID_ATTRIBUTES.includes(attribute.localName))) {
        throw new Error('an element the post-quantum signature does not cover has an ID');
      }
    }
  }
};

/**
 * Verify the ML-DSA signature of a hybrid Response. Returns true when it
 * verifies and false when there is none and none is required; throws otherwise.
 */
const verifyPostQuantumSignature = (xml: string, options: PostQuantumOptions): boolean => {
  const sanitized = sanitizeXML(xml);
  const doc = parseFromString(sanitized) as unknown as Document;
  const root = doc.documentElement;
  const extensions = elementChildren(root).filter((child) => isElement(child, PROTOCOL_NS, 'Extensions'));
  if (extensions.length > 1) {
    throw new Error('the Response has more than one samlp:Extensions');
  }
  const signatures = extensions.length
    ? Array.from(extensions[0].getElementsByTagNameNS(XMLDSIG_NS, 'Signature'))
    : [];
  if (signatures.length === 0) {
    if (options.required) {
      throw new Error('the post-quantum signature is missing');
    }
    return false;
  }
  if (signatures.length > 1 || signatures[0].parentNode !== extensions[0]) {
    throw new Error('samlp:Extensions must hold exactly one Signature, as a child');
  }
  const [signature] = signatures;

  const allowedSignatureAlgorithms = options.allowedSignatureAlgorithms ?? [...SIGNATURE_CONTEXT_ALGORITHMS];
  const allowedHashAlgorithms = options.allowedHashAlgorithms ?? DEFAULT_HASH_ALGORITHMS;
  assertHybridShape(signature, root, allowedSignatureAlgorithms, allowedHashAlgorithms);
  assertNoIdsOutsideDigest([
    ...elementChildren(root).filter((child) => isElement(child, XMLDSIG_NS, 'Signature')),
    signature,
  ]);

  const context = signatureContextFor(signature, signatureContextOption(options.signatureContext));
  const signed = new SignedXml();
  registerAlgorithms(signed, { context: context.length > 0 ? context : undefined });
  signed.CanonicalizationAlgorithms[FILTER2_NS] = RootSignaturesFilter;
  signed.loadSignature(signature);

  let failure: unknown;
  for (const cert of options.publicKey.split(',')) {
    signed.getCertFromKeyInfo = () => certToPEM(cert.trim());
    try {
      if (signed.checkSignature(sanitized)) {
        return true;
      }
    } catch (error) {
      failure = error;
    }
  }
  throw new Error('the post-quantum signature does not verify', { cause: failure });
};

export { signHybridResponse, verifyPostQuantumSignature };
