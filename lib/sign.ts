import { SignedXml } from 'xml-crypto';
import { PubKeyInfo } from './cert';
import { registerAlgorithms, signingAlgorithmFor, signingContext, XMLDSIG_MORE_2026_NS } from './algorithms';
import type { SigningKeyOptions } from './algorithms';
import { ASSERTION_NS } from './constants';

const issuerXPath = `/*[local-name(.)="Issuer" and namespace-uri(.)="${ASSERTION_NS}"]`;

export interface SignOptions extends SigningKeyOptions {
  /**
   * The context, a UTF-8 string or bytes of at most 255 octets, to sign an
   * ML-DSA signature with. A non-empty context is written in a
   * `SignatureContext` element; other key types refuse one.
   */
  signatureContext?: string | Buffer;
}

// xml-crypto writes SignatureMethod without content, so the SignatureContext
// (draft-eastlake-rfc9231bis-xmlsec-uris, section 3.3.17) is added to the
// SignedInfo it builds, before that SignedInfo is signed.
const writeSignatureContext = (sig: SignedXml, signatureAlgorithm: string, context: Buffer) => {
  const internals = sig as unknown as { createSignedInfo: (doc: Document, prefix?: string) => string };
  const createSignedInfo = internals.createSignedInfo.bind(sig);
  internals.createSignedInfo = (doc, prefix) => {
    const qualified = `${prefix ? `${prefix}:` : ''}SignatureMethod`;
    const empty = `<${qualified} Algorithm="${signatureAlgorithm}" />`;
    const signedInfo = createSignedInfo(doc, prefix);
    if (!signedInfo.includes(empty)) {
      throw new Error('Unable to write SignatureContext: SignatureMethod not found');
    }
    return signedInfo.replace(
      empty,
      `<${qualified} Algorithm="${signatureAlgorithm}">` +
        `<dsig-more26:SignatureContext xmlns:dsig-more26="${XMLDSIG_MORE_2026_NS}">` +
        `${context.toString('base64')}</dsig-more26:SignatureContext></${qualified}>`
    );
  };
};

const sign = (
  xml: string,
  signingKey: string,
  publicKey: string,
  xPath: string,
  options: SignOptions = {}
) => {
  if (!xml) {
    throw new Error('Please specify xml');
  }
  if (!signingKey) {
    throw new Error('Please specify signingKey');
  }

  const { signatureAlgorithm, digestAlgorithm } = signingAlgorithmFor(signingKey, options);
  const context = signingContext(signatureAlgorithm, options.signatureContext);

  const sig = new SignedXml({
    privateKey: signingKey,
    signatureAlgorithm,
    getKeyInfoContent: PubKeyInfo(publicKey),
    canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
  });
  registerAlgorithms(sig, { context });
  if (context) {
    writeSignatureContext(sig, signatureAlgorithm, context);
  }
  sig.addReference({
    xpath: xPath,
    transforms: [
      'http://www.w3.org/2000/09/xmldsig#enveloped-signature',
      'http://www.w3.org/2001/10/xml-exc-c14n#',
    ],
    digestAlgorithm,
  });
  sig.computeSignature(xml, {
    location: { reference: xPath + issuerXPath, action: 'after' },
  });

  return sig.getSignedXml();
};

export { sign, writeSignatureContext };
