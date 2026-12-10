import crypto from 'crypto';
import { SignedXml } from 'xml-crypto';
import type { HashAlgorithm, SignatureAlgorithm } from 'xml-crypto';
import { certToPEM } from './cert';

type Digest = 'sha256' | 'sha384' | 'sha512';

const RSA_SHA1 = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
// RFC 6931, section 2.3.2.
const RSA_SHA384 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384';
const RSA_SHA512 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512';
const RSA_PKCS1_URIS: readonly string[] = [RSA_SHA1, RSA_SHA256, RSA_SHA384, RSA_SHA512];

// RFC 6931, section 2.3.6.
const ECDSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';
const ECDSA_SHA384 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384';
const ECDSA_SHA512 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512';

// RFC 6931, section 2.3.10: RSASSA-PSS with MGF1 on the same hash and a salt
// as long as the digest.
const RSA_PSS_URIS: Record<Digest, string> = {
  sha256: 'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1',
  sha384: 'http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1',
  sha512: 'http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1',
};

const DIGEST_LENGTHS: Record<Digest, number> = { sha256: 32, sha384: 48, sha512: 64 };

const isDigest = (hash: string): hash is Digest => hash in DIGEST_LENGTHS;

// draft-eastlake-rfc9231bis-xmlsec-uris, section 3.3.15.
const XMLDSIG_MORE_2026_NS = 'http://www.w3.org/2026/08/xmldsig-more#';
const ML_DSA_NAMESPACE = XMLDSIG_MORE_2026_NS;
const ML_DSA_PARAMETER_SETS = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'] as const;
type MlDsaParameterSet = (typeof ML_DSA_PARAMETER_SETS)[number];

const DIGEST_URIS: Record<Digest, string> = {
  sha256: 'http://www.w3.org/2001/04/xmlenc#sha256',
  // RFC 6931, section 2.1.3.
  sha384: 'http://www.w3.org/2001/04/xmldsig-more#sha384',
  sha512: 'http://www.w3.org/2001/04/xmlenc#sha512',
};

const ECDSA_BY_CURVE: Record<string, { signatureAlgorithm: string; digest: Digest }> = {
  prime256v1: { signatureAlgorithm: ECDSA_SHA256, digest: 'sha256' },
  secp384r1: { signatureAlgorithm: ECDSA_SHA384, digest: 'sha384' },
  secp521r1: { signatureAlgorithm: ECDSA_SHA512, digest: 'sha512' },
};

// The Reference digest follows the parameter set's security category.
const ML_DSA_DIGEST: Record<MlDsaParameterSet, Digest> = {
  'ml-dsa-44': 'sha256',
  'ml-dsa-65': 'sha384',
  'ml-dsa-87': 'sha512',
};

// The implemented algorithms that take a context, which the draft (section
// 3.3.17) lets a SignatureContext accompany.
const SIGNATURE_CONTEXT_ALGORITHMS: readonly string[] = ML_DSA_PARAMETER_SETS.map(
  (parameterSet) => ML_DSA_NAMESPACE + parameterSet
);

const isMlDsa = (type: string | undefined): type is MlDsaParameterSet =>
  (ML_DSA_PARAMETER_SETS as readonly string[]).includes(type ?? '');

/**
 * Choices about the signing key that the key alone does not settle. Leaving
 * them out signs as before.
 */
export interface SigningKeyOptions {
  /**
   * The hash a plain RSA key signs with, as RSASSA-PKCS1-v1_5: `sha256`
   * (RSA-SHA256, the default), `sha384` (RSA-SHA384) or `sha512`
   * (RSA-SHA512). The Reference digest follows it. `sha384` and `sha512` are
   * refused for any other key type, whose key already fixes the hash.
   */
  rsaDigest?: 'sha256' | 'sha384' | 'sha512';
  /**
   * The smallest RSA or RSA-PSS modulus, in bits, to sign with; a shorter key
   * is refused. Unset, any size is accepted. Other key types are unaffected.
   * CNSA 1.0 pairs SHA-384 with RSA keys of at least 3072 bits.
   */
  minRsaKeyBits?: number;
}

const RSA_PKCS1_BY_DIGEST: Record<Digest, string> = {
  sha256: RSA_SHA256,
  sha384: RSA_SHA384,
  sha512: RSA_SHA512,
};

const RSA_DIGESTS: readonly string[] = Object.keys(RSA_PKCS1_BY_DIGEST);

const checkSigningKeyOptions = (
  type: string | undefined,
  details: crypto.AsymmetricKeyDetails | undefined,
  options: SigningKeyOptions
) => {
  const { rsaDigest, minRsaKeyBits } = options;
  if (rsaDigest !== undefined && !RSA_DIGESTS.includes(rsaDigest)) {
    throw new Error(`rsaDigest must be one of sha256, sha384 or sha512, not '${rsaDigest}'`);
  }
  if (minRsaKeyBits !== undefined && !(Number.isInteger(minRsaKeyBits) && minRsaKeyBits > 0)) {
    throw new Error(`minRsaKeyBits must be a positive whole number, not ${minRsaKeyBits}`);
  }
  if (rsaDigest !== undefined && rsaDigest !== 'sha256' && type !== 'rsa') {
    throw new Error(`rsaDigest '${rsaDigest}' needs an RSA key, not '${type}'`);
  }
  if (minRsaKeyBits !== undefined && (type === 'rsa' || type === 'rsa-pss')) {
    const bits = details?.modulusLength ?? 0;
    if (bits < minRsaKeyBits) {
      const name = type === 'rsa' ? 'RSA' : 'RSA-PSS';
      throw new Error(
        `Unsupported signing key: ${name} key is ${bits} bits, under the minimum of ${minRsaKeyBits}`
      );
    }
  }
};

export interface SigningAlgorithm {
  /** The SignatureMethod Algorithm URI. */
  signatureAlgorithm: string;
  /** The DigestMethod Algorithm URI. */
  digestAlgorithm: string;
}

// Why an RSA-PSS key's restrictions rule out RSASSA-PSS on `hash` as the
// RFC 6931 URIs define it, or undefined when they allow it. Node.js applies a
// key's restrictions over the options it is given.
const rsaPssMismatch = (details: crypto.AsymmetricKeyDetails | undefined, hash: Digest) => {
  const keyHash = details?.hashAlgorithm;
  if (keyHash !== undefined && keyHash !== hash) {
    return `RSA-PSS key requires '${keyHash}', but the signature uses '${hash}'`;
  }
  const mgf1 = details?.mgf1HashAlgorithm;
  if (mgf1 !== undefined && mgf1 !== hash) {
    return `RSA-PSS key requires MGF1 with '${mgf1}', but its hash is '${hash}'`;
  }
  const minimumSalt = details?.saltLength;
  if (minimumSalt !== undefined && minimumSalt > DIGEST_LENGTHS[hash]) {
    return `RSA-PSS key requires a salt of at least ${minimumSalt} bytes, but ${hash} uses ${DIGEST_LENGTHS[hash]}`;
  }
  return undefined;
};

const rsaPssAlgorithm = (details: crypto.AsymmetricKeyDetails | undefined): SigningAlgorithm => {
  const hash = details?.hashAlgorithm ?? 'sha256';
  if (!isDigest(hash)) {
    throw new Error(
      `Unsupported signing key: RSA-PSS key requires '${hash}', not one of sha256, sha384 or sha512`
    );
  }
  const mismatch = rsaPssMismatch(details, hash);
  if (mismatch) {
    throw new Error(`Unsupported signing key: ${mismatch}`);
  }
  return { signatureAlgorithm: RSA_PSS_URIS[hash], digestAlgorithm: DIGEST_URIS[hash] };
};

/**
 * The signature and digest algorithms used to sign with `key`, a PEM private
 * key. RSA keys sign with RSA-SHA256, or the hash `options.rsaDigest` names;
 * RSA-PSS keys sign with RSASSA-PSS on
 * the key's hash (SHA-256 when unrestricted); EC keys on P-256, P-384 and
 * P-521 sign with ECDSA and the hash matching the curve; ML-DSA keys sign
 * with ML-DSA. Any other key type throws, and so does a key `options` rules
 * out.
 */
const signingAlgorithmFor = (
  key: string | crypto.KeyObject,
  options: SigningKeyOptions = {}
): SigningAlgorithm => {
  const keyObject = typeof key === 'string' ? crypto.createPrivateKey(key) : key;
  const type = keyObject.asymmetricKeyType;
  checkSigningKeyOptions(type, keyObject.asymmetricKeyDetails, options);

  if (type === 'rsa') {
    const digest = options.rsaDigest ?? 'sha256';
    return { signatureAlgorithm: RSA_PKCS1_BY_DIGEST[digest], digestAlgorithm: DIGEST_URIS[digest] };
  }

  if (type === 'rsa-pss') {
    return rsaPssAlgorithm(keyObject.asymmetricKeyDetails);
  }

  if (type === 'ec') {
    const curve = keyObject.asymmetricKeyDetails?.namedCurve;
    const ecdsa = curve ? ECDSA_BY_CURVE[curve] : undefined;
    if (!ecdsa) {
      throw new Error(`Unsupported signing key: EC curve '${curve}' is not one of P-256, P-384 or P-521`);
    }
    return { signatureAlgorithm: ecdsa.signatureAlgorithm, digestAlgorithm: DIGEST_URIS[ecdsa.digest] };
  }

  if (isMlDsa(type)) {
    return {
      signatureAlgorithm: ML_DSA_NAMESPACE + type,
      digestAlgorithm: DIGEST_URIS[ML_DSA_DIGEST[type]],
    };
  }

  throw new Error(`Unsupported signing key type '${type}'`);
};

const asKeyObject = (key: crypto.KeyLike, create: (key: string | Buffer) => crypto.KeyObject) =>
  key instanceof crypto.KeyObject ? key : create(key as string | Buffer);

// XML-DSig carries an ECDSA signature as the raw r || s concatenation
// (RFC 4050, section 3.3), not the DER structure OpenSSL produces by default.
class EcdsaSignature implements SignatureAlgorithm {
  constructor(
    private readonly uri: string,
    private readonly digest: Digest
  ) {}

  getSignature(signedInfo: crypto.BinaryLike, privateKey: crypto.KeyLike): string {
    const data = typeof signedInfo === 'string' ? Buffer.from(signedInfo) : signedInfo;
    const key = asKeyObject(privateKey, crypto.createPrivateKey);
    return crypto
      .sign(this.digest, data as NodeJS.ArrayBufferView, { key, dsaEncoding: 'ieee-p1363' })
      .toString('base64');
  }

  verifySignature(material: string, key: crypto.KeyLike, signatureValue: string): boolean {
    const keyObject = asKeyObject(key, crypto.createPublicKey);
    const publicKey = keyObject.type === 'public' ? keyObject : crypto.createPublicKey(keyObject);
    // Node.js picks the scheme from the key, so without this an RSA certificate
    // would verify a document that names an ECDSA algorithm.
    if (publicKey.asymmetricKeyType !== 'ec') {
      return false;
    }
    return crypto.verify(
      this.digest,
      Buffer.from(material),
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(signatureValue, 'base64')
    );
  }

  getAlgorithmName(): string {
    return this.uri;
  }
}

class RsaSha384Signature implements SignatureAlgorithm {
  getSignature(signedInfo: crypto.BinaryLike, privateKey: crypto.KeyLike): string {
    const data = typeof signedInfo === 'string' ? Buffer.from(signedInfo) : signedInfo;
    const key = asKeyObject(privateKey, crypto.createPrivateKey);
    return crypto
      .sign('sha384', data as NodeJS.ArrayBufferView, { key, padding: crypto.constants.RSA_PKCS1_PADDING })
      .toString('base64');
  }

  verifySignature(material: string, key: crypto.KeyLike, signatureValue: string): boolean {
    const keyObject = asKeyObject(key, crypto.createPublicKey);
    const publicKey = keyObject.type === 'public' ? keyObject : crypto.createPublicKey(keyObject);
    if (publicKey.asymmetricKeyType !== 'rsa') {
      return false;
    }
    return crypto.verify(
      'sha384',
      Buffer.from(material),
      { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
      Buffer.from(signatureValue, 'base64')
    );
  }

  getAlgorithmName(): string {
    return RSA_SHA384;
  }
}

class RsaPssSignature implements SignatureAlgorithm {
  constructor(private readonly digest: Digest) {}

  private readonly options = {
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
  };

  getSignature(signedInfo: crypto.BinaryLike, privateKey: crypto.KeyLike): string {
    const data = typeof signedInfo === 'string' ? Buffer.from(signedInfo) : signedInfo;
    const key = asKeyObject(privateKey, crypto.createPrivateKey);
    return crypto
      .sign(this.digest, data as NodeJS.ArrayBufferView, { key, ...this.options })
      .toString('base64');
  }

  verifySignature(material: string, key: crypto.KeyLike, signatureValue: string): boolean {
    const keyObject = asKeyObject(key, crypto.createPublicKey);
    const publicKey = keyObject.type === 'public' ? keyObject : crypto.createPublicKey(keyObject);
    const type = publicKey.asymmetricKeyType;
    if (
      type !== 'rsa' &&
      (type !== 'rsa-pss' || rsaPssMismatch(publicKey.asymmetricKeyDetails, this.digest))
    ) {
      return false;
    }
    return crypto.verify(
      this.digest,
      Buffer.from(material),
      { key: publicKey, ...this.options },
      Buffer.from(signatureValue, 'base64')
    );
  }

  getAlgorithmName(): string {
    return RSA_PSS_URIS[this.digest];
  }
}

// Pure ML-DSA over the canonical SignedInfo, with the context named by the
// SignatureMethod's SignatureContext (empty when there is none).
class MlDsaSignature implements SignatureAlgorithm {
  constructor(
    private readonly parameterSet: MlDsaParameterSet,
    private readonly context?: Buffer
  ) {}

  getSignature(signedInfo: crypto.BinaryLike, privateKey: crypto.KeyLike): string {
    const data = typeof signedInfo === 'string' ? Buffer.from(signedInfo) : signedInfo;
    const key = asKeyObject(privateKey, crypto.createPrivateKey);
    return crypto
      .sign(null, data as NodeJS.ArrayBufferView, { key, context: this.context })
      .toString('base64');
  }

  verifySignature(material: string, key: crypto.KeyLike, signatureValue: string): boolean {
    const keyObject = asKeyObject(key, crypto.createPublicKey);
    const publicKey = keyObject.type === 'public' ? keyObject : crypto.createPublicKey(keyObject);
    if (publicKey.asymmetricKeyType !== this.parameterSet) {
      return false;
    }
    return crypto.verify(
      null,
      Buffer.from(material),
      { key: publicKey, context: this.context },
      Buffer.from(signatureValue, 'base64')
    );
  }

  getAlgorithmName(): string {
    return ML_DSA_NAMESPACE + this.parameterSet;
  }
}

class Sha384 implements HashAlgorithm {
  getHash(xml: string): string {
    return crypto.createHash('sha384').update(xml, 'utf8').digest('base64');
  }

  getAlgorithmName(): string {
    return DIGEST_URIS.sha384;
  }
}

const ADDED_SIGNATURE_ALGORITHMS: Record<string, new () => SignatureAlgorithm> = {
  [RSA_SHA384]: RsaSha384Signature,
  [ECDSA_SHA256]: class extends EcdsaSignature {
    constructor() {
      super(ECDSA_SHA256, 'sha256');
    }
  },
  [ECDSA_SHA384]: class extends EcdsaSignature {
    constructor() {
      super(ECDSA_SHA384, 'sha384');
    }
  },
  [ECDSA_SHA512]: class extends EcdsaSignature {
    constructor() {
      super(ECDSA_SHA512, 'sha512');
    }
  },
  ...Object.fromEntries(
    (Object.keys(RSA_PSS_URIS) as Digest[]).map((digest) => [
      RSA_PSS_URIS[digest],
      class extends RsaPssSignature {
        constructor() {
          super(digest);
        }
      },
    ])
  ),
};

const mlDsaAlgorithms = (context?: Buffer) =>
  Object.fromEntries(
    ML_DSA_PARAMETER_SETS.map((parameterSet) => [
      ML_DSA_NAMESPACE + parameterSet,
      class extends MlDsaSignature {
        constructor() {
          super(parameterSet, context);
        }
      },
    ])
  );

/**
 * Add the algorithms xml-crypto does not ship (ECDSA, ML-DSA, RSASSA-PSS on
 * SHA-384 and SHA-512, and the SHA-384 digest) to a SignedXml instance's
 * registries. `context` is the ML-DSA context to verify with.
 */
const registerAlgorithms = (signed: SignedXml, { context }: { context?: Buffer } = {}) => {
  signed.SignatureAlgorithms = {
    ...signed.SignatureAlgorithms,
    ...ADDED_SIGNATURE_ALGORITHMS,
    ...mlDsaAlgorithms(context),
  };
  signed.HashAlgorithms = { ...signed.HashAlgorithms, [DIGEST_URIS.sha384]: Sha384 };
};

/**
 * Sign `data` outside XML, such as the HTTP-Redirect binding's query string,
 * with the algorithm `signingAlgorithmFor(key)` reports and in the encoding
 * its URI requires. Returns that URI and the base64 signature.
 * `signatureContext` is the ML-DSA context to sign with; `rsaDigest` and
 * `minRsaKeyBits` are as for `signingAlgorithmFor`.
 */
const signDetached = (
  data: string | Buffer,
  key: string | crypto.KeyObject,
  options: { signatureContext?: string | Buffer } & SigningKeyOptions = {}
): { signatureAlgorithm: string; signature: string } => {
  const keyObject = typeof key === 'string' ? crypto.createPrivateKey(key) : key;
  const { signatureAlgorithm } = signingAlgorithmFor(keyObject, options);
  const registry = new SignedXml();
  registerAlgorithms(registry, { context: signingContext(signatureAlgorithm, options.signatureContext) });
  const algorithm = new registry.SignatureAlgorithms[signatureAlgorithm]();
  // xml-crypto's own RSA algorithms accept only PEM strings and buffers.
  const pem = keyObject.export({ type: 'pkcs8', format: 'pem' });
  return { signatureAlgorithm, signature: algorithm.getSignature(Buffer.from(data), pem) };
};

const MAX_SIGNATURE_CONTEXT_OCTETS = 255;

const signatureContextOption = (signatureContext: string | Buffer | undefined): Buffer | undefined => {
  if (signatureContext === undefined) {
    return undefined;
  }
  const context = Buffer.from(signatureContext);
  if (context.length > MAX_SIGNATURE_CONTEXT_OCTETS) {
    throw new Error(`signatureContext must be at most ${MAX_SIGNATURE_CONTEXT_OCTETS} octets`);
  }
  return context;
};

const signingContext = (
  signatureAlgorithm: string,
  signatureContext: string | Buffer | undefined
): Buffer | undefined => {
  const context = signatureContextOption(signatureContext);
  if (!context || context.length === 0) {
    return undefined;
  }
  if (!SIGNATURE_CONTEXT_ALGORITHMS.includes(signatureAlgorithm)) {
    throw new Error(`signatureContext is only allowed with ML-DSA, not '${signatureAlgorithm}'`);
  }
  return context;
};

const DETACHED_SIGNATURE_ALGORITHMS: readonly string[] = [
  RSA_SHA256,
  RSA_SHA384,
  RSA_SHA512,
  ...Object.values(RSA_PSS_URIS),
  ECDSA_SHA256,
  ECDSA_SHA384,
  ECDSA_SHA512,
  ...SIGNATURE_CONTEXT_ALGORITHMS,
];

export interface VerifyDetachedOptions {
  /**
   * Accepted signature algorithm URIs. Defaults to every implemented
   * algorithm except RSA-SHA1, which is accepted only when listed here.
   */
  allowedSignatureAlgorithms?: string[];
  /**
   * The context ML-DSA signatures are verified with: a UTF-8 string or bytes,
   * at most 255 octets. Defaults to the empty context.
   */
  signatureContext?: string | Buffer;
}

const detachedPublicKey = (key: string | crypto.KeyObject): crypto.KeyObject => {
  if (key instanceof crypto.KeyObject) {
    return key.type === 'public' ? key : crypto.createPublicKey(key);
  }
  return crypto.createPublicKey(key.includes('-----BEGIN') ? key : certToPEM(key.replace(/\s/g, '')));
};

/**
 * Verify a signature made outside XML, such as the HTTP-Redirect binding's
 * query string, the counterpart of `signDetached`. `signature` is base64 and
 * `signatureAlgorithm` its URI (the binding's SigAlg); `publicKey` is a
 * certificate (PEM or bare base64), a public key PEM or a KeyObject. Returns
 * whether the signature verifies, and throws when the algorithm is not
 * implemented or not allowed, or the key cannot be read. A key of another
 * type than the algorithm names never verifies.
 */
const verifyDetached = (
  data: string | Buffer,
  signature: string,
  signatureAlgorithm: string,
  publicKey: string | crypto.KeyObject,
  options: VerifyDetachedOptions = {}
): boolean => {
  const context = signatureContextOption(options.signatureContext);
  const registry = new SignedXml();
  registerAlgorithms(registry, { context: context && context.length > 0 ? context : undefined });
  if (!Object.prototype.hasOwnProperty.call(registry.SignatureAlgorithms, signatureAlgorithm)) {
    throw new Error(`signature algorithm '${signatureAlgorithm}' is not supported`);
  }
  const allowed = options.allowedSignatureAlgorithms ?? DETACHED_SIGNATURE_ALGORITHMS;
  if (!allowed.includes(signatureAlgorithm)) {
    throw new Error(`signature algorithm '${signatureAlgorithm}' is not allowed`);
  }
  const key = detachedPublicKey(publicKey);
  // xml-crypto's RSA algorithms let Node.js pick the scheme from the key.
  if (RSA_PKCS1_URIS.includes(signatureAlgorithm) && key.asymmetricKeyType !== 'rsa') {
    return false;
  }
  const algorithm = new registry.SignatureAlgorithms[signatureAlgorithm]();
  try {
    return algorithm.verifySignature(Buffer.from(data) as unknown as string, key, signature) === true;
  } catch {
    return false;
  }
};

export {
  DIGEST_URIS,
  signingAlgorithmFor,
  signDetached,
  verifyDetached,
  signatureContextOption,
  signingContext,
  MAX_SIGNATURE_CONTEXT_OCTETS,
  registerAlgorithms,
  SIGNATURE_CONTEXT_ALGORITHMS,
  XMLDSIG_MORE_2026_NS,
  ECDSA_SHA256,
  ECDSA_SHA384,
  ECDSA_SHA512,
};
