import { getAttribute, thumbprint } from './utils';
import { xmlToObject, buildXml } from './xml';
import type { XmlValue } from './xml';
import { ensurePemArmor, stripCertHeaderAndFooter } from './cert';

import crypto from 'crypto';
import { SignedXml } from 'xml-crypto';
import { registerAlgorithms } from './algorithms';
import { METADATA_NS, PROTOCOL_NS, XMLDSIG_NS } from './constants';

type ParseMetadataOptions = {
  // Reject the metadata unless every SSO descriptor lists this NameIDFormat.
  validateNameIDFormat?: string;
};

type MetadataEndpoints = { postUrl?: string; redirectUrl?: string };

type ParsedMetadata = {
  // HTTP-POST and HTTP-Redirect SingleSignOnService (or, for SP metadata,
  // AssertionConsumerService) locations.
  sso: MetadataEndpoints;
  slo: MetadataEndpoints;
  entityID?: string;
  // Signing certificates, comma-separated, with their SHA-1 thumbprints and
  // expiry dates in the same order.
  publicKey?: string;
  thumbprint?: string;
  validTo?: string;
  // 'idp' for an IDPSSODescriptor, 'sp' for an SPSSODescriptor.
  loginType: 'idp' | 'sp';
};

// An element with attributes (Go's encoding/xml puts xmlns on every element)
// is parsed as { $: {...}, _: text } rather than a plain string.
const elementText = (element: unknown): string | undefined =>
  typeof element === 'string' ? element : (element as { _?: string } | undefined)?._;

// Child elements under `name` in the uncollapsed tree: always a list there,
// or nothing.
const listOf = (node: XmlValue | null | undefined, name: string): XmlValue[] => {
  const value = getAttribute<XmlValue | undefined>(node, name);
  return Array.isArray(value) ? value : [];
};

const parseMetadata = async (
  idpMeta: string,
  validateOpts: ParseMetadataOptions = {}
): Promise<ParsedMetadata> => {
  // Some Providers do not escape the & character in the metadata, for now these have been encountered in errorURL
  idpMeta = idpMeta.replace(/errorURL=".*?"/g, '');
  const res = xmlToObject(idpMeta, { attrkey: '$' });
  // Without this, a document that is not metadata at all (an empty one, a
  // SAML Response, an EntitiesDescriptor aggregate) was reported as missing
  // its certificate. xmlToObject yields '' for an empty element, which still counts
  // as present.
  if (res?.EntityDescriptor === undefined || res?.EntityDescriptor === null) {
    throw new Error('Invalid metadata: missing EntityDescriptor element.');
  }
  const entityID = getAttribute<string | undefined>(res, 'EntityDescriptor.$.entityID');
  let X509Certificates: string[] = [];
  const X509CertificatesWithoutSigningAttr: string[] = [];
  let ssoPostUrl: string | undefined;
  let ssoRedirectUrl: string | undefined;
  let loginType: ParsedMetadata['loginType'] = 'idp';
  let sloRedirectUrl: string | undefined;
  let sloPostUrl: string | undefined;

  let ssoDes = listOf(res, 'EntityDescriptor.IDPSSODescriptor');
  if (ssoDes.length === 0) {
    ssoDes = listOf(res, 'EntityDescriptor.SPSSODescriptor');
    if (ssoDes.length > 0) {
      loginType = 'sp';
    }
  }

  for (const ssoDesRec of ssoDes) {
    for (const keyDesRec of listOf(ssoDesRec, 'KeyDescriptor')) {
      const x509cert = elementText(getAttribute(keyDesRec, 'KeyInfo[0].X509Data[0].X509Certificate[0]'));
      if (getAttribute(keyDesRec, '$.use') === 'signing') {
        if (x509cert) {
          X509Certificates.push(x509cert);
        }
      } else {
        if (x509cert) {
          X509CertificatesWithoutSigningAttr.push(x509cert);
        }
      }
    }

    const ssoSvc = listOf(ssoDesRec, 'SingleSignOnService');
    for (const ssoSvcRec of ssoSvc.length > 0 ? ssoSvc : listOf(ssoDesRec, 'AssertionConsumerService')) {
      if (getAttribute(ssoSvcRec, '$.Binding', '').endsWith('HTTP-POST')) {
        ssoPostUrl = getAttribute<string>(ssoSvcRec, '$.Location');
      } else if (getAttribute(ssoSvcRec, '$.Binding', '').endsWith('HTTP-Redirect')) {
        ssoRedirectUrl = getAttribute<string>(ssoSvcRec, '$.Location');
      }
    }

    for (const sloSvcRec of listOf(ssoDesRec, 'SingleLogoutService')) {
      if (getAttribute(sloSvcRec, '$.Binding', '').endsWith('HTTP-Redirect')) {
        sloRedirectUrl = getAttribute<string>(sloSvcRec, '$.Location');
      } else if (getAttribute(sloSvcRec, '$.Binding', '').endsWith('HTTP-POST')) {
        sloPostUrl = getAttribute<string>(sloSvcRec, '$.Location');
      }
    }

    if (validateOpts?.validateNameIDFormat) {
      let validNameIDFormat = false;
      for (const nameIDFormat of listOf(ssoDesRec, 'NameIDFormat')) {
        if (validateOpts?.validateNameIDFormat === nameIDFormat) {
          validNameIDFormat = true;
        }
      }

      if (!validNameIDFormat) {
        throw new Error(
          `Invalid nameIDFormat. Please set 'Name ID Format' to ${validateOpts.validateNameIDFormat}`
        );
      }
    }
  }

  if (X509Certificates.length === 0) {
    if (X509CertificatesWithoutSigningAttr.length !== 0) {
      X509Certificates = X509CertificatesWithoutSigningAttr;
    } else {
      throw new Error(`Could not find X509Certificate in the ${loginType === 'sp' ? 'SP' : 'IdP'} metadata.`);
    }
  }

  // Built field by field so that only the fields that were found are set.
  const ret = {
    sso: {},
    slo: {},
  } as ParsedMetadata;

  if (entityID) {
    ret.entityID = entityID;
  }

  const tPrints: string[] = [];
  const validTos: string[] = [];
  for (const X509Certificate of X509Certificates) {
    tPrints.push(thumbprint(X509Certificate));
    validTos.push(new crypto.X509Certificate(ensurePemArmor(X509Certificate)).validTo);
  }

  if (X509Certificates.length > 0) {
    ret.publicKey = X509Certificates.map((_) => _.trim()).join(',');
  }

  if (tPrints.length > 0) {
    ret.thumbprint = tPrints.join(',');
  }
  if (validTos.length > 0) {
    ret.validTo = validTos.join(',');
  }

  if (ssoPostUrl) {
    ret.sso.postUrl = ssoPostUrl;
  }

  if (ssoRedirectUrl) {
    ret.sso.redirectUrl = ssoRedirectUrl;
  }

  if (sloRedirectUrl) {
    ret.slo.redirectUrl = sloRedirectUrl;
  }

  if (sloPostUrl) {
    ret.slo.postUrl = sloPostUrl;
  }

  ret.loginType = loginType;

  return ret;
};

const ALGSUPPORT_NS = 'urn:oasis:names:tc:SAML:metadata:algsupport';

/**
 * The signature and digest algorithm URIs an entity verifies, most preferred
 * first, advertised as in SAML V2.0 Metadata Profile for Algorithm Support.
 */
type AlgorithmSupport = {
  signingMethods?: string[];
  digestMethods?: string[];
};

const algorithmSupportExtensions = ({ signingMethods = [], digestMethods = [] }: AlgorithmSupport) => {
  const registry = new SignedXml();
  registerAlgorithms(registry);
  for (const uri of signingMethods) {
    if (!Object.prototype.hasOwnProperty.call(registry.SignatureAlgorithms, uri)) {
      throw new Error(`Unsupported signing method '${uri}'`);
    }
  }
  for (const uri of digestMethods) {
    if (!Object.prototype.hasOwnProperty.call(registry.HashAlgorithms, uri)) {
      throw new Error(`Unsupported digest method '${uri}'`);
    }
  }
  if (signingMethods.length === 0 && digestMethods.length === 0) {
    return {};
  }
  const listed = (uris: string[]) => uris.map((uri) => ({ '@Algorithm': uri }));
  return {
    'md:Extensions': {
      '@xmlns:alg': ALGSUPPORT_NS,
      ...(digestMethods.length > 0 ? { 'alg:DigestMethod': listed(digestMethods) } : {}),
      ...(signingMethods.length > 0 ? { 'alg:SigningMethod': listed(signingMethods) } : {}),
    },
  };
};

const createIdPMetadataXML = ({
  ssoUrl,
  sloUrl,
  entityId,
  x509cert,
  wantAuthnRequestsSigned,
  signingMethods,
  digestMethods,
}: {
  ssoUrl: string;
  sloUrl?: string;
  entityId: string;
  x509cert: string;
  wantAuthnRequestsSigned: boolean;
} & AlgorithmSupport): string => {
  x509cert = stripCertHeaderAndFooter(x509cert);

  const today = new Date();
  const nodes = {
    'md:EntityDescriptor': {
      '@xmlns:md': METADATA_NS,
      '@entityID': entityId,
      '@validUntil': new Date(today.setFullYear(today.getFullYear() + 10)).toISOString(),
      'md:IDPSSODescriptor': {
        '@WantAuthnRequestsSigned': wantAuthnRequestsSigned,
        '@protocolSupportEnumeration': PROTOCOL_NS,
        ...algorithmSupportExtensions({ signingMethods, digestMethods }),
        'md:KeyDescriptor': {
          '@use': 'signing',
          'ds:KeyInfo': {
            '@xmlns:ds': XMLDSIG_NS,
            'ds:X509Data': {
              'ds:X509Certificate': {
                '#text': x509cert,
              },
            },
          },
        },
        'md:NameIDFormat': {
          '#text': 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
        },
        'md:SingleSignOnService': [
          {
            '@Binding': 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
            '@Location': ssoUrl,
          },
          {
            '@Binding': 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
            '@Location': ssoUrl,
          },
        ],
        ...(sloUrl
          ? {
              'md:SingleLogoutService': [
                {
                  '@Binding': 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
                  '@Location': sloUrl,
                },
                {
                  '@Binding': 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
                  '@Location': sloUrl,
                },
              ],
            }
          : {}),
      },
    },
  };

  return buildXml(nodes, { encoding: 'UTF-8', standalone: false, pretty: true });
};

// Most preferred first. CBC stays for Entra ID, which encrypts with aes256-cbc.
const SP_ENCRYPTION_ALGORITHMS = [
  'http://www.w3.org/2009/xmlenc11#aes256-gcm',
  'http://www.w3.org/2009/xmlenc11#aes128-gcm',
  'http://www.w3.org/2001/04/xmlenc#aes256-cbc',
] as const;

const createSPMetadataXML = ({
  entityId,
  publicKeyString,
  acsUrl,
  encryption,
  authnRequestsSigned = false,
  signingMethods,
  digestMethods,
}: {
  entityId: string;
  publicKeyString: string;
  acsUrl: string;
  encryption: boolean;
  authnRequestsSigned?: boolean;
} & AlgorithmSupport): string => {
  // Like createIdPMetadataXML, accept a PEM string: X509Certificate must carry
  // only the base64 body, not the BEGIN/END lines.
  const x509cert = stripCertHeaderAndFooter(publicKeyString);
  const today = new Date();

  const keyDescriptor: Record<string, unknown>[] = [
    {
      '@use': 'signing',
      'ds:KeyInfo': {
        '@xmlns:ds': XMLDSIG_NS,
        'ds:X509Data': {
          'ds:X509Certificate': {
            '#text': x509cert,
          },
        },
      },
    },
  ];

  if (encryption) {
    keyDescriptor.push({
      '@use': 'encryption',
      'ds:KeyInfo': {
        '@xmlns:ds': XMLDSIG_NS,
        'ds:X509Data': {
          'ds:X509Certificate': {
            '#text': x509cert,
          },
        },
      },
      'md:EncryptionMethod': SP_ENCRYPTION_ALGORITHMS.map((algorithm) => ({ '@Algorithm': algorithm })),
    });
  }

  const nodes = {
    'md:EntityDescriptor': {
      '@xmlns:md': METADATA_NS,
      '@entityID': entityId,
      '@validUntil': new Date(today.setFullYear(today.getFullYear() + 10)).toISOString(),
      'md:SPSSODescriptor': {
        ...(authnRequestsSigned ? { '@AuthnRequestsSigned': true } : {}),
        '@protocolSupportEnumeration': PROTOCOL_NS,
        ...algorithmSupportExtensions({ signingMethods, digestMethods }),
        'md:KeyDescriptor': keyDescriptor,
        'md:NameIDFormat': {
          '#text': 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
        },
        'md:AssertionConsumerService': {
          '@index': 1,
          '@Binding': 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
          '@Location': acsUrl,
        },
      },
    },
  };

  return buildXml(nodes, { encoding: 'UTF-8', standalone: false, pretty: true });
};

export { parseMetadata, createIdPMetadataXML, createSPMetadataXML, SP_ENCRYPTION_ALGORITHMS };
export type { ParseMetadataOptions, ParsedMetadata, MetadataEndpoints, AlgorithmSupport };
