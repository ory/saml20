import { getAttribute, setOwn } from './utils';
import type { AssertedNameID } from './typings';
import type { XmlNode, XmlValue } from './xml';

const permanentNameIdentifier = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
const nameIdentifierClaimType = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier';
const emailAddressClaimType = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress';
const givenNameClaimType = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname';
const surnameClaimType = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname';
const nameidFormatEmailAddress = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

function getClaims(attributes: XmlValue[]) {
  const claims: Record<string, unknown> = {};

  attributes.forEach(function attributesForEach(attribute: XmlValue) {
    const attrs = getAttribute<Record<string, string> | undefined>(attribute, '@');
    if (!attrs) {
      throw new Error('Attribute without attributes.');
    }
    const attributeName = attrs.Name;
    const friendlyName = attrs.FriendlyName;

    const extProp = getExtendedProp(attribute, 'AttributeValue', 'NameID');

    setOwn(claims, attributeName, extProp.result);

    if (friendlyName === 'email') {
      claims[emailAddressClaimType] = extProp.result;
    } else if (friendlyName === 'givenName') {
      claims[givenNameClaimType] = extProp.result;
    } else if (friendlyName === 'sn') {
      claims[surnameClaimType] = extProp.result;
    }

    if (extProp.format === permanentNameIdentifier) {
      claims[nameIdentifierClaimType] = extProp.result;
    }
  });

  return claims;
}

function trimWords(phrase: string) {
  return phrase
    .split(' ')
    .map(function wordMapping(w: string) {
      return w.trim();
    })
    .filter(function wordFiltering(w: string) {
      return !!w;
    })
    .join(' ');
}

// The text of an element (trimmed word by word), or of each element of a list,
// or of the `extraProp` child when the element has no text of its own, with
// the element's Format attribute.
function getExtendedProp(
  obj: XmlValue | undefined,
  prop?: string,
  extraProp?: string
): { result?: unknown; format?: string | null } {
  let result: XmlValue | undefined = prop ? getAttribute<XmlValue | undefined>(obj, prop) : obj;
  const format = getAttribute<string | null>(result, '@.Format', null) || null;

  const text = getAttribute<XmlValue | undefined>(result, '_');
  if (text) {
    result = text;
  }

  if (typeof result === 'string') {
    return {
      result: trimWords(result),
      format,
    };
  } else if (Array.isArray(result)) {
    // Build a new array rather than overwriting the parsed object in place.
    return { result: result.map((item) => getProp(item)), format };
  } else if (extraProp && result && result[extraProp]) {
    return getExtendedProp(result[extraProp]);
  }

  return {};
}

function getProp(obj: XmlValue | undefined, prop?: string, extraProp?: string): unknown {
  return getExtendedProp(obj, prop, extraProp).result;
}

// The Subject NameID with its attributes, its value kept exactly as asserted:
// a LogoutRequest has to name the subject the IdP issued, whitespace included.
const assertedNameId = (assertion: XmlNode): AssertedNameID | undefined => {
  const nameId = getAttribute<unknown>(assertion, 'Subject.NameID');
  const element =
    typeof nameId === 'object' && nameId !== null
      ? (nameId as { _?: unknown; '@'?: Record<string, unknown> })
      : undefined;
  const value = typeof nameId === 'string' ? nameId : element?._;

  if (typeof value !== 'string' || value === '') {
    return undefined;
  }

  const text = (name: string): string | undefined => {
    const attribute = element?.['@']?.[name];
    return typeof attribute === 'string' && attribute !== '' ? attribute : undefined;
  };
  const format = text('Format');
  const nameQualifier = text('NameQualifier');
  const spNameQualifier = text('SPNameQualifier');

  return {
    value,
    ...(format && { format }),
    ...(nameQualifier && { nameQualifier }),
    ...(spNameQualifier && { spNameQualifier }),
  };
};

const parse = (assertion: XmlNode) => {
  let claims: Record<string, unknown> = {};
  const attributes = getAttribute<XmlValue | undefined>(assertion, 'AttributeStatement.Attribute');

  if (attributes) {
    claims = getClaims(Array.isArray(attributes) ? attributes : [attributes]);
  }

  const subjectNameObj = getExtendedProp(assertion, 'Subject.NameID');
  const subjectName = subjectNameObj.result;

  if (subjectName && !claims[nameIdentifierClaimType]) {
    claims[nameIdentifierClaimType] = subjectName;
  }

  if (subjectName && subjectNameObj.format === nameidFormatEmailAddress && !claims[emailAddressClaimType]) {
    claims[emailAddressClaimType] = subjectName;
  }

  const audiences = getAudienceRestrictions(assertion)
    .flat()
    .filter((audience): audience is string => typeof audience === 'string');

  return {
    audience: audiences[0],
    audiences,
    claims: claims,
    issuer: getProp(assertion, 'Issuer') as string,
    sessionIndex: getProp(assertion, 'AuthnStatement.@.SessionIndex') as string,
    nameId: assertedNameId(assertion),
    assertionId: getAssertionId(assertion),
    notOnOrAfter: getNotOnOrAfter(assertion),
  };
};

// Audiences are compared exactly. A prefix match would accept an assertion
// issued for any identifier that merely starts with the relying party's.
const audienceCheck = (audience: unknown, expectedAudience: unknown) =>
  typeof audience === 'string' && typeof expectedAudience === 'string' && audience === expectedAudience;

const toArray = <T>(value: T | T[] | undefined | null): T[] => {
  if (value === undefined || value === null) {
    return [];
  }
  return Array.isArray(value) ? value : [value];
};

// The <Audience> values of each <AudienceRestriction>, in document order.
const getAudienceRestrictions = (assertion: XmlNode): unknown[][] =>
  toArray(getAttribute<XmlValue | undefined>(assertion, 'Conditions.AudienceRestriction')).map(
    (restriction) =>
      toArray(getAttribute<XmlValue | undefined>(restriction, 'Audience')).map((audience) =>
        getProp(audience)
      )
  );

// SAML core 2.5.1.4: an assertion may carry several <AudienceRestriction>
// elements, and each must be satisfied; within one <AudienceRestriction> the
// <Audience> values are alternatives, so any one of them may name the relying
// party. `realm` is the relying party's own identifier, or a list of them;
// an Audience must equal one of them exactly.
const validateAudience = (assertion: XmlNode, realm: unknown) => {
  try {
    const expected = toArray(realm);
    const restrictions = getAudienceRestrictions(assertion);
    if (restrictions.length === 0 || expected.length === 0) {
      return false;
    }

    return restrictions.every((audiences) => {
      return audiences.some((audience) =>
        expected.some((expectedAudience) => audienceCheck(audience, expectedAudience))
      );
    });
  } catch {
    return false;
  }
};

// The attribute map of an element in the collapsed tree ('@' key), or {}.
const attributesOf = (element: XmlNode): Record<string, string> =>
  getAttribute<Record<string, string>>(element, '@', {}) || {};

const clockSkewMs = 10 * 60 * 1000; // 10 minutes clock skew.

const BEARER_METHOD = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';

// Collect the SubjectConfirmationData elements across the SubjectConfirmation
// entries: all of them, or with `bearerOnly` only those of bearer
// confirmations. Bearer assertions carry their expiration here rather than
// (or in addition to) Conditions.
const getSubjectConfirmationData = (
  assertion: XmlNode,
  { bearerOnly = false }: { bearerOnly?: boolean } = {}
): XmlNode[] => {
  const confirmations = toArray(getAttribute<XmlValue | undefined>(assertion, 'Subject.SubjectConfirmation'));
  const data: XmlNode[] = [];
  for (const confirmation of confirmations) {
    if (bearerOnly && getAttribute(confirmation, '@.Method') !== BEARER_METHOD) {
      continue;
    }
    const scd = getAttribute<XmlValue | undefined>(confirmation, 'SubjectConfirmationData');
    for (const item of toArray(scd)) {
      if (typeof item === 'object' && !Array.isArray(item)) {
        data.push(item);
      }
    }
  }
  return data;
};

// Check a [NotBefore, NotOnOrAfter] window against now, applying clock skew.
// Returns 'unbounded' when no NotOnOrAfter is present (the window has no upper
// limit), 'valid' when now is inside the window, and 'invalid' when a bound is
// present but unparseable or now falls outside it.
type WindowResult = 'valid' | 'invalid' | 'unbounded';
const checkWindow = (notBefore?: string, notOnOrAfter?: string): WindowResult => {
  const now = Date.now();

  if (notBefore) {
    const ms = new Date(notBefore).getTime();
    if (Number.isNaN(ms) || now < ms - clockSkewMs) {
      return 'invalid';
    }
  }

  if (!notOnOrAfter) {
    return 'unbounded';
  }
  const ms = new Date(notOnOrAfter).getTime();
  if (Number.isNaN(ms) || now > ms + clockSkewMs) {
    return 'invalid';
  }
  return 'valid';
};

const validateExpiration = (assertion: XmlNode) => {
  // The <Conditions> window is an absolute constraint on the assertion (SAML
  // core 2.5.1): when present it must be satisfied. A present-but-unparseable
  // bound is treated as invalid.
  const conditionsNotBefore = getAttribute<string | undefined>(assertion, 'Conditions.@.NotBefore');
  const conditionsNotOnOrAfter = getAttribute<string | undefined>(assertion, 'Conditions.@.NotOnOrAfter');
  const conditionsResult = checkWindow(conditionsNotBefore, conditionsNotOnOrAfter);
  if (conditionsResult === 'invalid') {
    return false;
  }

  // The Web Browser SSO profile (4.1.4.3) requires verifying the NotOnOrAfter on
  // the bearer SubjectConfirmationData, independently of Conditions. Multiple
  // SubjectConfirmation elements are alternatives (core 2.4.1.1), so when any
  // bearer confirmation carries a NotOnOrAfter, at least one such confirmation
  // must still be within its window — even if Conditions is otherwise valid.
  const bearerBounds = getSubjectConfirmationData(assertion).filter((scd) => attributesOf(scd).NotOnOrAfter);
  if (bearerBounds.length > 0) {
    return bearerBounds.some((scd) => {
      const attrs = attributesOf(scd);
      return checkWindow(attrs.NotBefore, attrs.NotOnOrAfter) === 'valid';
    });
  }

  // No bearer expiration is present: rely on a satisfied Conditions upper bound.
  // An assertion with no enforceable upper bound anywhere is rejected rather
  // than treated as "never expires" (the original NaN defect).
  return conditionsResult === 'valid';
};

// InResponseTo read from the outer <Response> wrapper. Only trust this when the
// whole Response is signed; the wrapper is unsigned in the common
// assertion-only-signed case.
const getInResponseTo = (xml: XmlNode): string | undefined => {
  return getProp(xml, 'Response.@.InResponseTo') as string | undefined;
};

// InResponseTo carried inside the bearer SubjectConfirmationData. This element
// lives inside the <Assertion> and is therefore covered by the assertion
// signature even when the outer <Response> wrapper is not signed.
const getSubjectConfirmationInResponseTo = (assertion: XmlNode): string | undefined => {
  for (const scd of getSubjectConfirmationData(assertion)) {
    const inResponseTo = attributesOf(scd).InResponseTo;
    if (inResponseTo) {
      return inResponseTo;
    }
  }
  return undefined;
};

// Destination read from the outer <Response> wrapper. Like getInResponseTo,
// only trust this when the whole Response is signed.
const getDestination = (xml: XmlNode): string | undefined => {
  return getProp(xml, 'Response.@.Destination') as string | undefined;
};

// Attributes of the bearer SubjectConfirmationData elements only. These live
// inside the <Assertion> and are covered by the assertion signature even when
// the outer <Response> wrapper is not signed.
const getBearerSubjectConfirmationData = (assertion: XmlNode): Record<string, string>[] =>
  getSubjectConfirmationData(assertion, { bearerOnly: true }).map(attributesOf);

// Whether the signed content addresses the assertion to one of `recipients`,
// the endpoints the caller accepts the response at:
// - A signed Response/@Destination, when present, must equal one of them.
// - When any bearer SubjectConfirmationData carries a Recipient, ONE bearer
//   confirmation must satisfy the Web Browser SSO profile checks together
//   (profiles 4.1.4.2 and 4.1.4.3): its Recipient equals one of them AND its
//   own [NotBefore, NotOnOrAfter] window is currently valid. Confirmations are
//   alternatives, so a matching Recipient on a lapsed confirmation cannot be
//   combined with the valid window of a confirmation for another endpoint.
// - A Recipient attribute counts as present even when it is empty: an empty
//   Recipient never matches, so it cannot fall back to the Destination.
// - When no bearer confirmation carries a Recipient, only a signed
//   Destination can name the endpoint, so it must be present.
// - `bypassExpiration` skips the window part only, matching the option of the
//   same name on validate(); the Recipient still has to match.
// The Destination and the Recipient may name different listed endpoints:
// identity providers often set the two in separate fields, and every listed
// endpoint is one the caller accepts.
const validateRecipient = (
  assertion: XmlNode,
  signedDestination: string | undefined,
  recipient: string | string[],
  { bypassExpiration = false }: { bypassExpiration?: boolean } = {}
): boolean => {
  const candidates = Array.isArray(recipient) ? recipient : [recipient];
  const isCandidate = (value: string): boolean => candidates.some((candidate) => candidate === value);

  if (signedDestination !== undefined && !isCandidate(signedDestination)) {
    return false;
  }

  const withRecipient = getBearerSubjectConfirmationData(assertion).filter(
    (attrs) => attrs.Recipient !== undefined
  );
  if (withRecipient.length === 0) {
    return signedDestination !== undefined;
  }

  return withRecipient.some(
    (attrs) =>
      isCandidate(attrs.Recipient) &&
      (bypassExpiration || checkWindow(attrs.NotBefore, attrs.NotOnOrAfter) === 'valid')
  );
};

const getAssertionId = (assertion: XmlNode): string | undefined => {
  return getAttribute<string | undefined>(assertion, '@.ID');
};

// The effective NotOnOrAfter after which the assertion can no longer validate,
// mirroring validateExpiration. Both gates must hold, so the assertion stops
// validating at the EARLIEST of the enforced upper bounds: the absolute
// Conditions/@NotOnOrAfter and the bearer confirmation. Because bearer
// confirmations are alternatives, the bearer side is governed by the LATEST
// SubjectConfirmationData/@NotOnOrAfter. Callers key replay-cache TTLs off this
// value, so it must reflect the real window in which the assertion can validate.
const getNotOnOrAfter = (assertion: XmlNode): string | undefined => {
  const upperBounds: string[] = [];

  const conditionsNotOnOrAfter = getAttribute<string | undefined>(assertion, 'Conditions.@.NotOnOrAfter');
  if (conditionsNotOnOrAfter) {
    upperBounds.push(conditionsNotOnOrAfter);
  }

  let latestBearer: string | undefined;
  let latestBearerMs = -Infinity;
  for (const scd of getSubjectConfirmationData(assertion)) {
    const value = attributesOf(scd).NotOnOrAfter;
    if (!value) {
      continue;
    }
    const ms = new Date(value).getTime();
    if (!Number.isNaN(ms) && ms > latestBearerMs) {
      latestBearerMs = ms;
      latestBearer = value;
    }
  }
  if (latestBearer) {
    upperBounds.push(latestBearer);
  }

  let earliest: string | undefined;
  let earliestMs = Infinity;
  for (const value of upperBounds) {
    const ms = new Date(value).getTime();
    if (!Number.isNaN(ms) && ms < earliestMs) {
      earliestMs = ms;
      earliest = value;
    }
  }
  return earliest;
};

const saml20 = {
  getInResponseTo,
  getSubjectConfirmationInResponseTo,
  getDestination,
  validateRecipient,
  getAssertionId,
  getNotOnOrAfter,
  validateExpiration,
  validateAudience,
  parse,
};

export default saml20;
