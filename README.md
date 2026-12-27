# SAML 2.0 parser and validator

![Build Status](https://github.com/ory/saml20/actions/workflows/node.js.yml/badge.svg)

A SAML 2.0 library for Node.js: it validates SAML Responses, and creates and parses AuthnRequests, logout messages and metadata. It started as a fork of [saml20](https://github.com/leandrob/saml20) and has since diverged from it. Ory maintains it, and it is published on npm as [`@boxyhq/saml20`](https://www.npmjs.com/package/@boxyhq/saml20).

## Installation

```bash
$ npm install @boxyhq/saml20
```

## Usage

`validate()` returns a promise.

### saml.validate(rawResponse, options)

Verifies a SAML Response (or a lone Assertion) and resolves with the user's profile. It rejects when anything fails: an unsuccessful `StatusCode`, a missing or invalid signature, an expired assertion, or a failed audience, `InResponseTo`, `Recipient` or replay check.

`rawResponse` is the XML as a string (decode the base64 `SAMLResponse` form field first).

`options` (TypeScript: `ValidateOptions`):

- `publicKey`: the trusted IdP signing certificate, as base64 DER or PEM. Several certificates (for key rotation) are separated by commas.
- `thumbprint`: the SHA-1 thumbprint(s) of a trusted certificate, comma-separated. The certificate itself is taken from the `KeyInfo` of the signature being verified. Pass either `publicKey` or `thumbprint`, not both.
- `privateKey` (optional): decrypts an `EncryptedAssertion`.
- `audience`: the expected audience, or a list of accepted ones. Every `AudienceRestriction` in the assertion must name one of them exactly. Fails with `Invalid audience.` A missing or empty value fails with `audience is required.`
- `inResponseTo` (optional): the ID of the `AuthnRequest` this response answers. When set, the signed content must carry the same `InResponseTo`; a missing value fails. Fails with `Invalid InResponseTo.`
- `recipient` (optional). The ACS URL the response was posted to, or a list of ACS URLs it may have been posted to (for an SP that accepts responses at several addresses). When set, the signed content must name it (one of them, each candidate judged on its own): a signed `Response/@Destination` must equal it, when any bearer `SubjectConfirmationData` carries a `Recipient`, one bearer confirmation must both name it and be within its own `NotBefore`/`NotOnOrAfter` window (so `NotOnOrAfter` is required on it; `bypassExpiration` skips this window check but not the `Recipient` match), and at least one of the two must be present. An empty `Recipient` counts as present and never matches. The unsigned `Response` wrapper is never used. Fails with `Invalid Recipient.` An empty string, an empty list or a list with an empty entry fails with `recipient must be a non-empty URL or a non-empty list of them.`
- `assertionReplayValidator` (optional): `(info) => boolean | Promise<boolean>`, called after every other check passes, with `{ assertionId, sessionIndex, notOnOrAfter, inResponseTo }` from the signed assertion. Return `true` if the assertion was already used, and the response is rejected as a replay. Keep each entry until at least `notOnOrAfter` plus 10 minutes, the clock skew `validate()` allows.
- `bypassExpiration` (optional). This flag indicates expiration validation bypass (useful for testing, not recommended in production environments);
- `allowedSignatureAlgorithms` / `allowedHashAlgorithms` (optional). Algorithm allowlists forwarded to `validateSignature`, see below.
- `maxSignatureReferences` (optional). Ceiling on `SignedInfo/Reference` elements, forwarded to `validateSignature`, see below.
- `signatureContext` (optional). The ML-DSA context, forwarded to `validateSignature`, see below.
- `postQuantum` (optional). Verify the ML-DSA half of a hybrid-signed Response, see [Hybrid post-quantum signatures](#hybrid-post-quantum-signatures).
- `reportEncryption` (optional). When the assertion was encrypted, return how in `profile.encryption`: `dataAlgorithm` and `keyTransportAlgorithm`, the `EncryptionMethod` algorithm URIs of the `EncryptedData` and the `EncryptedKey`, and `signaturePlacement`, which is `response` when the signature verifies over the response as received, encrypted assertion included, and `assertion_only` when it verifies only once the assertion is decrypted. It describes the assertion that validated, and is left out when that assertion was not encrypted or another assertion in the response makes it uncertain which one was decrypted. It does not change which responses validate. A response with both its assertion and the `Response` signed costs one more signature verification.
- `decryptSignedOnly` (optional). Decrypt an `EncryptedAssertion` only once the signature of the `Response` verifies over the response as received. A response that isn't signed, or whose signature verifies only after decryption, is rejected with `Invalid assertion signature.` and is not decrypted. Many IdPs sign only the assertion by default and must be set to sign the response as well. Responses without an encrypted assertion validate as before. Without this option, a `Response` signature that verifies over the response as received is still checked before the assertion is decrypted, and every other response is decrypted first. Once the `Response` signature has verified this way, the assertion read is the first one in the response after decryption, where the decrypted assertion comes last: a plaintext assertion beside the encrypted one is read in its place, whichever of them carries its own signature.

```javascript
const saml = require('@boxyhq/saml20').default;

const profile = await saml.validate(rawResponse, {
  publicKey: 'MIICDzCCAXygAwIBAgIQVWXAvbbQyI5Bc...',
  audience: 'https://sp.example.com',
  inResponseTo: requestId,
  recipient: 'https://sp.example.com/acs',
});

const { claims, issuer, sessionIndex, assertionId, notOnOrAfter } = profile;
```

Errors are `Error`s with a fixed message. When the cause is more specific (for example, why a signature failed), the error is a `WrapError` and the cause is in `error.inner`.

### saml.parseIssuer(rawResponse)

Returns the `Issuer` of a SAML Response without validating anything. Use it to find out which IdP a response claims to come from, so you can pick the certificate to pass to `validate()`.

```javascript
const issuer = saml.parseIssuer(rawResponse);
```

### saml.parseResponse(rawResponse)

Parses a SAML Response once and returns `{ xml, issuer }`, where `issuer` is what `parseIssuer()` returns. Pass the result to `validate()` in place of the raw response, and it reuses the parse instead of parsing the response again. The parsed document stays inside the library, so nothing outside it can change what `validate()` reads. The result is frozen and can be validated more than once.

```javascript
const parsed = saml.parseResponse(rawResponse);
const profile = await saml.validate(parsed, {
  publicKey: certificateFor(parsed.issuer),
  audience,
  inResponseTo,
});
```

### saml.validateSignature(xml, publicKey, thumbprint, options?)

Verifies the XML signature on `xml` and returns the signed XML. Read the document from that return value, not from `xml`: only the signed content is covered. It throws when the signature is invalid or cannot be checked; a signature that does not verify fails with `invalid signature: the signature does not verify`. Pass either `publicKey` (one certificate, or several separated by commas for key rotation) or `thumbprint`, not both.

The signature verified is the message's own: a `ds:Signature` inside `samlp:Extensions`, where a hybrid signer puts its post-quantum signature, is never selected. A message signed only inside `samlp:Extensions` is rejected with `invalid signature: no Signature element found`.

`options` (optional) restricts which algorithms are accepted:

- `allowedSignatureAlgorithms` — accepted `SignatureMethod` URIs.
- `allowedHashAlgorithms` — accepted `DigestMethod` URIs.

When an allowlist is omitted, every algorithm this library can verify is accepted: RSA-SHA1, RSA-SHA256, RSA-SHA384, RSA-SHA512, RSASSA-PSS with SHA-256, SHA-384 or SHA-512 (`sha256-rsa-MGF1`, `sha384-rsa-MGF1`, `sha512-rsa-MGF1`), ECDSA-SHA256, ECDSA-SHA384 and ECDSA-SHA512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures, and SHA-1, SHA-256, SHA-384 and SHA-512 digests. When one is given, a document using any other algorithm is rejected; an empty list rejects everything.

- `maxSignatureReferences` — maximum number of `Reference` elements accepted in the signature's `SignedInfo` (default 16). A SAML signature carries exactly one. The ceiling bounds the work `xml-crypto` does before it verifies `SignatureValue`: every Reference is canonicalized first, so an unbounded list is an unauthenticated CPU denial of service. A document over the ceiling is rejected with `invalid signature: SignedInfo declares N References; at most M are allowed`, before any canonicalization.
- `signatureContext` — the context, a string (UTF-8) or a Buffer of at most 255 octets, that ML-DSA signatures are verified with. When it is given, a `SignatureContext` element in the signature must match it (`invalid signature: SignatureContext does not match the expected context`), and an ML-DSA signature without one is rejected unless the context is empty (`invalid signature: SignatureContext is missing`). When it is omitted, the `SignatureContext` content is used, or the empty context when there is none. Pass it whenever your application uses a context: otherwise the document chooses it.

```javascript
var saml = require('@boxyhq/saml20').default;

var signedXml = saml.validateSignature(xml, publicKey, null, {
  allowedSignatureAlgorithms: [
    'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
  ],
  allowedHashAlgorithms: [
    'http://www.w3.org/2001/04/xmlenc#sha256',
    'http://www.w3.org/2001/04/xmlenc#sha512',
  ],
});
```

### Signing algorithms

`sign()`, `createSAMLResponse()` and a signed `request()` pick the signature algorithm from the type of the signing key:

| Signing key                                    | SignatureMethod                                                                  | DigestMethod                |
| ---------------------------------------------- | -------------------------------------------------------------------------------- | --------------------------- |
| RSA                                            | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` (see `rsaDigest` below)      | SHA-256                     |
| RSA-PSS, unrestricted or restricted to SHA-256 | `http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1`                         | SHA-256                     |
| RSA-PSS restricted to SHA-384 or SHA-512       | `http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1` or `#sha512-rsa-MGF1`   | SHA-384 or SHA-512          |
| EC on P-256                                    | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`                            | SHA-256                     |
| EC on P-384                                    | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384`                            | SHA-384                     |
| EC on P-521                                    | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512`                            | SHA-512                     |
| ML-DSA-44, ML-DSA-65 or ML-DSA-87              | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `#ml-dsa-65` or `#ml-dsa-87` | SHA-256, SHA-384 or SHA-512 |

ML-DSA follows [draft-eastlake-rfc9231bis-xmlsec-uris](https://datatracker.ietf.org/doc/draft-eastlake-rfc9231bis-xmlsec-uris/): pure ML-DSA over the canonical `SignedInfo`, signed with the empty context unless `sign(xml, key, cert, xPath, { signatureContext })` names one. A non-empty context is written as a base64 `SignatureContext` element inside `SignatureMethod`, so it is signed too; other key types refuse a context. Verification follows section 3.3.17: the context comes from the `signatureContext` option when given, and from the `SignatureContext` element (in the `http://www.w3.org/2026/08/xmldsig-more#` namespace, inside `SignatureMethod`) otherwise. The element must be base64, at most 255 octets and appear at most once; it is only allowed with ML-DSA, and an element with that name in any other namespace is ignored. ML-DSA needs Node.js 24.8 or later.

#### Choosing the RSA hash and a minimum RSA key size

Two options change how a key signs. Both are opt-in: leave them out and every signature is made exactly as before. `sign(xml, key, cert, xPath, options)`, `createSAMLResponse({ ..., rsaDigest, minRsaKeyBits })`, `request({ ..., rsaDigest, minRsaKeyBits })`, `signHybridResponse(xml, { classical: { privateKey, publicKey, rsaDigest, minRsaKeyBits }, postQuantum })`, `signDetached(data, key, options)` and `signingAlgorithmFor(key, options)` all take them. `createSAMLResponse()` applies them to the Assertion and Response signatures, and to the classical half of a hybrid signature.

- `rsaDigest` — the hash a plain RSA key signs with, as RSASSA-PKCS1-v1_5: `'sha256'` (the default, `rsa-sha256`), `'sha384'` (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha384`) or `'sha512'` (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha512`). The Reference digest follows it: `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512`. `'sha384'` and `'sha512'` are refused for any other key type (`rsaDigest 'sha384' needs an RSA key, not 'ec'`), because RSA-PSS, EC and ML-DSA keys already fix their hash; `'sha256'` leaves them as they are. Any other value throws.
- `minRsaKeyBits` — the smallest RSA or RSA-PSS modulus to sign with, in bits. A shorter key is refused (`Unsupported signing key: RSA key is 2048 bits, under the minimum of 3072`). Keys of other types are unaffected. It must be a positive whole number.

CNSA 1.0 asks for RSA keys of at least 3072 bits with SHA-384, so an IdP with a plain RSA key can sign that way with:

```javascript
const xml = await saml.createSAMLResponse({
  ...params,
  privateKey,
  publicKey,
  rsaDigest: 'sha384',
  minRsaKeyBits: 3072,
});
```

Upgrade the receivers first. A receiver on this library verifies RSA-SHA512 by default, and RSA-SHA384 from 4.1.0 on; earlier releases reject RSA-SHA384. A receiver that passes `allowedSignatureAlgorithms` or `allowedHashAlgorithms` must add the URIs above.

Any other key is refused with an error instead of producing a signature that verifiers would reject: Ed25519 and other key types, EC keys on other curves, and RSA-PSS keys whose restrictions the RSASSA-PSS URIs cannot express (an MGF1 hash that differs from the message hash, or a minimum salt longer than the digest).

`saml.signingAlgorithmFor(privateKey, { rsaDigest, minRsaKeyBits }?)` returns `{ signatureAlgorithm, digestAlgorithm }` for a key without signing anything.

`saml.signDetached(data, privateKey, { signatureContext, rsaDigest, minRsaKeyBits }?)` signs bytes outside XML, such as the HTTP-Redirect binding's query string, and returns `{ signatureAlgorithm, signature }`, with the signature in base64. Use it instead of `crypto.sign()`: it applies the encoding the URI requires, such as the raw `r || s` form for ECDSA (Node.js produces DER by default) PSS padding with a digest-length salt for RSASSA-PSS, and no pre-hash for ML-DSA. `signatureContext` is the ML-DSA context, as for `sign()`; the verifier must use the same one. Pass the same `rsaDigest` to `signingAlgorithmFor()` when building `SigAlg`.

For the HTTP-Redirect binding (SAML bindings, section 3.4.4.1), the signature covers the query string `SAMLRequest=...&RelayState=...&SigAlg=...`, leaving out `RelayState` when there is none. `SAMLRequest` is the request XML compressed with raw DEFLATE (no zlib header), then base64-encoded, then URL-encoded. The XML itself is not signed in this binding, so call `request()` without `signingKey`. Parameters already in the SSO URL, such as `?tenant=example`, stay in the URL but are not signed:

```javascript
const zlib = require('zlib');

const { request } = saml.request({ ssoUrl, entityID, callbackUrl });
const samlRequest = zlib.deflateRawSync(request).toString('base64');
const sigAlg = saml.signingAlgorithmFor(privateKey).signatureAlgorithm;
const query = `SAMLRequest=${encodeURIComponent(samlRequest)}&SigAlg=${encodeURIComponent(sigAlg)}`;
const { signature } = saml.signDetached(query, privateKey);
const url = new URL(ssoUrl);
const existing = url.search.slice(1);
url.search = `${existing ? `${existing}&` : ''}${query}&Signature=${encodeURIComponent(signature)}`;
```

`saml.verifyDetached(data, signature, signatureAlgorithm, publicKey, options?)` is the counterpart: it verifies a base64 `signature` over `data` with the algorithm `signatureAlgorithm` names, and returns `true` or `false`. `publicKey` is a certificate (PEM or bare base64), a public key PEM or a `KeyObject`. It throws when the algorithm is not implemented or not allowed (`signature algorithm '<uri>' is not supported` or `... is not allowed`) and when the key cannot be read. A signature never verifies with a key of another type than the URI names, so an EC certificate does not verify a signature labelled `rsa-sha256`.

`options`:

- `allowedSignatureAlgorithms` — accepted signature algorithm URIs. When omitted, every algorithm in the table above is accepted, and RSA-SHA384 and RSA-SHA512; RSA-SHA1 is accepted only when this list names it.
- `signatureContext` — the context ML-DSA signatures are verified with, as for `validateSignature`. Defaults to the empty context.

To verify an HTTP-Redirect message, rebuild the signed string from the query exactly as it arrived, before any URL decoding: `SAMLRequest` or `SAMLResponse`, whichever the message carries, then `RelayState` when present, then `SigAlg`. Compare parameter names after URL-decoding them, so `%53AMLResponse` counts as `SAMLResponse`. Refuse a query that repeats a parameter, carries both or neither message parameter, or lacks `SigAlg` or `Signature`. URL-decode only `SigAlg` and `Signature`:

```javascript
const raw = new Map();
for (const pair of rawQuery.split('&')) {
  const [rawName] = pair.split('=', 1);
  const name = decodeURIComponent(rawName);
  if (raw.has(name)) {
    throw new Error(`${name} is repeated`);
  }
  raw.set(name, pair.slice(rawName.length + 1));
}
const messages = ['SAMLRequest', 'SAMLResponse'].filter((name) => raw.has(name));
if (messages.length !== 1 || !raw.has('SigAlg') || !raw.has('Signature')) {
  throw new Error('not a signed HTTP-Redirect message');
}
const signed = [messages[0], 'RelayState', 'SigAlg']
  .filter((name) => raw.has(name))
  .map((name) => `${name}=${raw.get(name)}`)
  .join('&');
const valid = saml.verifyDetached(
  signed,
  decodeURIComponent(raw.get('Signature')),
  decodeURIComponent(raw.get('SigAlg')),
  certificate
);
```

### Hybrid post-quantum signatures

A hybrid Response carries two signatures, so that forging it needs both a classical and an ML-DSA key. It follows the "separate hybrid" construction of Müller and Oupický, [Post-quantum XML and SAML Single Sign-On](https://petsymposium.org/popets/2024/popets-2024-0128.pdf) (PoPETs 2024), sections 5.2.2 and 7.2.2:

- The ML-DSA signature is in the Response's `samlp:Extensions`. Its one Reference points to the Response and has three transforms: enveloped-signature, an [XPath Filter 2.0](https://www.w3.org/TR/xmldsig-filter2/) `subtract` of `/*/*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#']`, and exclusive C14N. It covers the Response except the signatures that are children of the root.
- The classical signature is the usual child of the Response, made last, so it also covers the ML-DSA signature.

A verifier that knows only the classical signature verifies it and ignores `samlp:Extensions`. saml20 releases before the one that added hybrid signatures cannot: they may select the signature in `samlp:Extensions` and reject the Response. Check that an SP selects the root signature before sending it hybrid Responses.

`saml.signHybridResponse(xml, { classical: { privateKey, publicKey, rsaDigest?, minRsaKeyBits? }, postQuantum: { privateKey, publicKey, signatureContext? } })` signs a `samlp:Response` that has an ID and an Issuer and is not signed yet, creating `samlp:Extensions` after the Issuer when there is none. Sign the Assertion first if it is to be signed. `postQuantum.privateKey` must be an ML-DSA key, and `classical.privateKey` must not be one. `createSAMLResponse()` takes the same `postQuantum` keys.

`validate()` checks the ML-DSA signature when `postQuantum` is set:

- `publicKey`: the trusted ML-DSA certificate(s), comma-separated. The certificate in `KeyInfo` is never used.
- `required` (optional): reject a Response without an ML-DSA signature. Without it, such a Response validates on its classical signature, and the hybrid signature adds no protection: an attacker who can forge the classical signature removes the ML-DSA one.
- `allowedSignatureAlgorithms` (optional): defaults to ML-DSA-44, ML-DSA-65 and ML-DSA-87.
- `allowedHashAlgorithms` (optional): defaults to SHA-256, SHA-384 and SHA-512.
- `signatureContext` (optional): as for `validateSignature`.

An ML-DSA signature that is present must verify, whether or not it is required, and the Response must then also carry a verifying classical signature over the Response itself; a classical signature over the Assertion alone is not enough. The ML-DSA signature must have exactly the shape above: one `samlp:Extensions` holding one `ds:Signature` as a child, with exactly the elements, transforms and filter expression `signHybridResponse` writes, and an ML-DSA `SignatureMethod` even when `allowedSignatureAlgorithms` names others. No root signature or ML-DSA signature, nor any element inside them, may carry an ID attribute, since the ML-DSA signature does not cover them. Any failure rejects with `Invalid post-quantum signature.` and the reason in `error.inner`.

```javascript
const profile = await saml.validate(rawResponse, {
  publicKey: idpCertificate,
  audience: 'https://sp.example.com',
  postQuantum: { publicKey: idpMlDsaCertificate, required: true },
});
```

### Algorithms in generated metadata

`createIdPMetadataXML()` and `createSPMetadataXML()` take `signingMethods` and `digestMethods`, the signature and digest algorithm URIs the entity verifies, most preferred first. They are written as `alg:SigningMethod` and `alg:DigestMethod` in the role descriptor's `md:Extensions`, as in the [SAML V2.0 Metadata Profile for Algorithm Support](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-metadata-algsupport-v1.0-cs01.html). A peer that follows the profile signs with the first algorithm it supports, and may treat the list as required, so list only algorithms your verifier's allowlist accepts. A URI this library cannot verify is refused. Without them, no `md:Extensions` is written.

```javascript
const metadata = saml.createSPMetadataXML({
  entityId,
  publicKeyString,
  acsUrl,
  encryption: true,
  signingMethods: [
    'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256',
    'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
  ],
  digestMethods: ['http://www.w3.org/2001/04/xmlenc#sha256'],
});
```

## Upgrading: the signature algorithm follows the key

This version requires Node.js 24.8 or later, for ML-DSA in `node:crypto`.

RSA keys sign exactly as before. EC and RSA-PSS keys did not: earlier versions labelled every signature `rsa-sha256`, which means PKCS#1 v1.5, even when the key made an ECDSA or RSASSA-PSS signature. Verifiers that follow the URI rejected those signatures; this library accepted them only because Node.js picks the scheme from the key. They are now labelled with the URI that matches the signature, and ECDSA signatures use the `r || s` encoding XML Signature requires.

Upgrade the receivers before the signers. A receiver needs to verify the new URIs before it gets signatures from an upgraded EC, RSA-PSS or ML-DSA signer:

- A receiver on an earlier version of this library rejects ECDSA, ML-DSA and the SHA-384 and SHA-512 RSASSA-PSS URIs. It accepts `sha256-rsa-MGF1` unless its allowlist leaves it out.
- A receiver that passes `allowedSignatureAlgorithms` or `allowedHashAlgorithms` must add the URIs its signers will use, such as `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`, or `http://www.w3.org/2001/04/xmldsig-more#sha384` for P-384 and SHA-384 RSA-PSS keys.

Signatures made with the old `rsa-sha256` label by an EC or RSA-PSS key still verify, so upgraded receivers keep working with signers that have not upgraded yet.

## Upgrading to 2.0

2.0 removes APIs that were deprecated or that Polis no longer uses:

- Only the package root can be imported. `package.json` now has an `exports` map, so paths inside the package such as `@boxyhq/saml20/dist/typings` fail with `ERR_PACKAGE_PATH_NOT_EXPORTED` (and with TS2307 under `moduleResolution` `node16`, `nodenext` or `bundler`). Import from the root instead, for example `import type { SAMLProfile } from '@boxyhq/saml20'`. Everything the root exports is listed in `test/lib/compat.spec.ts`.
- `parse()` is gone. It returned a profile without checking the signature, expiry, audience or anything else, so its output could be forged. Use `validate()` to authenticate a response, and `parseIssuer()` to read the Issuer before validating (for example, to pick the IdP certificate).
- `decryptXml` and `PubKeyInfo` are no longer exported from the package root. They were internal helpers for `validate()` and `sign()`.
- `hasValidSignature` is removed. Use `validateSignature()`, which also rejects being given both a certificate and a thumbprint.
- `isMultiRootedXMLError` is removed. A multi-rooted document is rejected with the error `multirooted xml not allowed.`
- `strictAudienceValidation` is gone and audiences are always compared exactly. Before 2.0, without that option an `Audience` that merely started with the expected value was accepted (`https://sp.example.com/metadata.evil.example` passed for `https://sp.example.com/metadata`). If you relied on a prefix match, pass every accepted audience in `audience` instead.
- `validateSignature()` throws when the signature does not verify, where it used to return `null`. It now either returns the signed XML or throws.
- `audience` is required. Before 2.0, leaving it out skipped the audience check, so an assertion issued for any other service provider that trusts the same IdP was accepted.
- `parseMetadata()`, `parseSAMLRequest()`, `parseLogoutRequest()` and `parseLogoutResponse()` parse with the same XML parser as `validate()` (`@xmldom/xmldom`) instead of `xml2js`. They now reject a document with more than one root element. A namespace prefix the document uses without declaring it is still accepted (prefixes play no part in the result), as is a certificate element that carries attributes. Text and attribute values get the line-ending and whitespace normalization XML requires, so a certificate pasted with CRLF line endings comes back with LF in `publicKey` (its `thumbprint` is unchanged). A malformed document fails with the parser's message, for example `missing root element` instead of `Non-whitespace before first tag.`, and an `&` that does not start a reference (`a & b`) fails with `Invalid XML.`
- The XML that `request()`, `createSAMLResponse()`, `createLogoutRequest()`, `createLogoutResponse()`, `createIdPMetadataXML()` and `createSPMetadataXML()` produce is serialized by `xmlbuilder2` instead of `xmlbuilder`. The documents are the same except that a namespace declaration already in scope from an ancestor is not repeated on a descendant, and an element with empty text is written as `<a></a>` rather than `<a/>`. A `saml:Assertion` from `createSAMLResponse()` still declares every prefix it uses, so it stays self-contained when extracted from its `samlp:Response`.

## Tests

```bash
$ npm test            # node:test with coverage
$ npm run typecheck   # type-checks lib/ and test/
$ npm run lint       # oxlint
```

Fixtures live in `test/assets`. Tests that need a fresh validity window, or a shape the fixtures do not have, build and sign their own documents with the helpers in `test/helpers/fixtures.ts`.

## Contributing

Thanks for taking the time to contribute! Contributions are what make the open-source community such an amazing place to learn, inspire, and create. Any contributions you make will benefit everybody and are appreciated.

Report bugs in [GitHub issues](https://github.com/ory/saml20/issues). Please try to create bug reports that are:

- _Reproducible._ Include steps to reproduce the problem.
- _Specific._ Include as much detail as possible: which version, what environment, etc.
- _Unique._ Do not duplicate existing opened issues.
- _Scoped to a Single Bug._ One bug per report.

## Reporting Security Issues

[Responsible Disclosure](SECURITY.md)

## License

MIT
