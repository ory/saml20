import crypto from 'crypto';
import type { HashAlgorithm, SignatureAlgorithm, SignedXml } from 'xml-crypto';

type Digest = 'sha256' | 'sha384' | 'sha512';

const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

// RFC 6931, section 2.3.6.
const ECDSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';
const ECDSA_SHA384 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384';
const ECDSA_SHA512 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512';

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

export interface SigningAlgorithm {
  /** The SignatureMethod Algorithm URI. */
  signatureAlgorithm: string;
  /** The DigestMethod Algorithm URI. */
  digestAlgorithm: string;
  /** The Node.js digest name of the signature, e.g. `sha384`. */
  digest: Digest;
}

/**
 * The signature and digest algorithms used to sign with `key`, a PEM private
 * key. RSA keys sign with RSA-SHA256; EC keys on P-256, P-384 and P-521 sign
 * with ECDSA and the hash matching the curve. Any other key type throws.
 */
const signingAlgorithmFor = (key: string | crypto.KeyObject): SigningAlgorithm => {
  const keyObject = typeof key === 'string' ? crypto.createPrivateKey(key) : key;
  const type = keyObject.asymmetricKeyType;

  if (type === 'rsa') {
    return { signatureAlgorithm: RSA_SHA256, digestAlgorithm: DIGEST_URIS.sha256, digest: 'sha256' };
  }

  if (type === 'ec') {
    const curve = keyObject.asymmetricKeyDetails?.namedCurve;
    const ecdsa = curve ? ECDSA_BY_CURVE[curve] : undefined;
    if (!ecdsa) {
      throw new Error(`Unsupported signing key: EC curve '${curve}' is not one of P-256, P-384 or P-521`);
    }
    return { ...ecdsa, digestAlgorithm: DIGEST_URIS[ecdsa.digest] };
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

class Sha384 implements HashAlgorithm {
  getHash(xml: string): string {
    return crypto.createHash('sha384').update(xml, 'utf8').digest('base64');
  }

  getAlgorithmName(): string {
    return DIGEST_URIS.sha384;
  }
}

const ADDED_SIGNATURE_ALGORITHMS: Record<string, new () => SignatureAlgorithm> = {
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
};

/**
 * Add the algorithms xml-crypto does not ship (ECDSA signatures and the
 * SHA-384 digest) to a SignedXml instance's registries.
 */
const registerAlgorithms = (signed: SignedXml) => {
  signed.SignatureAlgorithms = { ...signed.SignatureAlgorithms, ...ADDED_SIGNATURE_ALGORITHMS };
  signed.HashAlgorithms = { ...signed.HashAlgorithms, [DIGEST_URIS.sha384]: Sha384 };
};

export { signingAlgorithmFor, registerAlgorithms, ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512 };
