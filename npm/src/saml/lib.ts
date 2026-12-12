import saml from '@boxyhq/saml20';
import type { SAMLProfile } from '@boxyhq/saml20/dist/typings';
import * as dbutils from '../db/utils';
import type { VerifiedUpstreamIdentity } from '../typings';
import claims from '../saml/claims';

type ValidatedSAMLProfile = SAMLProfile & {
  verifiedIdentity?: VerifiedUpstreamIdentity;
};

// Validate the SAMLResponse and extract the user profile
export const extractSAMLResponseAttributes = async (
  decodedResponse: string,
  validateOpts: ValidateOption
) => {
  const attributes: ValidatedSAMLProfile = await saml.validate(decodedResponse, validateOpts);

  if (attributes && attributes.claims) {
    delete attributes.verifiedIdentity;
    const verifiedNameID = attributes.verifiedSubjectNameID;
    if (verifiedNameID) {
      attributes.verifiedIdentity = {
        protocol: 'saml',
        issuer: attributes.issuer,
        subject: verifiedNameID.value,
        subjectFormat: verifiedNameID.format,
      };
    }

    // We map claims to our attributes id, email, firstName, lastName where possible. We also map original claims to raw
    attributes.claims = claims.map(attributes.claims);

    // Reject assertions without a NameID / subject id. Never derive an identity
    // key from sha256(email) (FR-002 / stigen-auth-8g5.35).
    if (!attributes.claims.id || !String(attributes.claims.id).trim()) {
      throw new Error(
        'SAML assertion is missing required NameID (id). Email-derived subject fallback is not allowed.'
      );
    }
  } else {
    throw new Error(
      'SAML assertion is missing required NameID (id). Email-derived subject fallback is not allowed.'
    );
  }

  // we'll send a ripemd160 hash of the id, this can be used in the case of email missing it can be used as the local part
  attributes.claims.idHash = dbutils.keyDigest(attributes.claims.id);

  return attributes;
};

export type ValidateOption = {
  thumbprint?: string;
  publicKey?: string;
  audience: string;
  privateKey: string;
  inResponseTo?: string;
};
