import { loadConfig } from './config';

const valid = {
  AEGIS_API_KEY: 'k'.repeat(32),
  AEGIS_API_ORG_ID: '00000000-0000-0000-0000-000000000001',
  DATABASE_URL: 'postgresql://localhost/db',
};

describe('loadConfig', () => {
  it('accepts a complete configuration and defaults the port', () => {
    expect(loadConfig(valid)).toEqual({ apiKey: 'k'.repeat(32), orgId: valid.AEGIS_API_ORG_ID, port: 3001 });
  });

  it('refuses a short key, a bad org id and a missing database URL, listing every problem', () => {
    expect(() => loadConfig({ AEGIS_API_KEY: 'short', AEGIS_API_ORG_ID: 'not-a-uuid' })).toThrow(
      /AEGIS_API_KEY[\s\S]*AEGIS_API_ORG_ID[\s\S]*DATABASE_URL/
    );
  });

  it('refuses a non-numeric port', () => {
    expect(() => loadConfig({ ...valid, PORT: 'abc' })).toThrow(/PORT/);
  });
});
