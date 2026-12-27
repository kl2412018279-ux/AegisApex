// api/src/config.ts
// Reads and checks the API's settings once at start-up. The API refuses to
// start without them rather than running open.

export interface ApiConfig {
  /** Shared secret clients send as `x-api-key` or `Authorization: Bearer`. */
  apiKey: string;
  /** The organization this key may read. Every query is scoped to it. */
  orgId: string;
  port: number;
}

export const API_CONFIG = Symbol('API_CONFIG');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ApiConfig {
  const problems: string[] = [];
  const apiKey = env.AEGIS_API_KEY ?? '';
  const orgId = env.AEGIS_API_ORG_ID ?? '';
  if (apiKey.length < 24) problems.push('AEGIS_API_KEY must be set and at least 24 characters long');
  if (!UUID.test(orgId)) problems.push('AEGIS_API_ORG_ID must be the UUID of an organization');
  if (!env.DATABASE_URL) problems.push('DATABASE_URL must be set (Supabase: Project Settings, Database, connection string)');
  const port = Number(env.PORT ?? 3001);
  if (!Number.isInteger(port) || port <= 0) problems.push('PORT must be a positive integer');
  if (problems.length) throw new Error(`Invalid configuration:\n- ${problems.join('\n- ')}`);
  return { apiKey, orgId, port };
}
