import crypto from 'crypto';
import saml from '@boxyhq/saml20';
import sinon from 'sinon';
import tap from 'tap';
import { extractSAMLResponseAttributes } from '../../src/saml/lib';

const dummyOpts = {
  audience: 'https://sso.stigen.ai',
  privateKey: 'unused-in-stub',
};

tap.test(
  'extractSAMLResponseAttributes rejects assertion without NameID even when email is present',
  async (t) => {
    const email = 'alice@acme.example';
    const emailSha256 = crypto.createHash('sha256').update(email).digest('hex');

    const stub = sinon.stub(saml, 'validate').resolves({
      audience: dummyOpts.audience,
      issuer: 'https://idp.acme.example',
      claims: {
        email,
        firstName: 'Alice',
        lastName: 'Example',
      },
    } as any);
    t.teardown(() => stub.restore());

    await t.rejects(
      extractSAMLResponseAttributes('<Response/>', dummyOpts),
      /SAML assertion is missing required NameID/
    );

    // Also ensure whitespace-only NameID is rejected and never replaced by sha256(email).
    stub.resolves({
      audience: dummyOpts.audience,
      issuer: 'https://idp.acme.example',
      claims: {
        id: '   ',
        email,
      },
    } as any);

    await t.rejects(
      extractSAMLResponseAttributes('<Response/>', dummyOpts),
      /SAML assertion is missing required NameID/
    );

    // Sanity check: when a NameID is present, it is preserved and never sha256(email).
    stub.resolves({
      audience: dummyOpts.audience,
      issuer: 'https://idp.acme.example',
      claims: {
        id: 'persistent-subject-123',
        email,
      },
    } as any);

    const profile = await extractSAMLResponseAttributes('<Response/>', dummyOpts);
    t.equal(profile.claims.id, 'persistent-subject-123');
    t.not(profile.claims.id, emailSha256);
  }
);
