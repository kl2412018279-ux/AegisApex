// realtime/src/config.ts
export interface RealtimeConfig {
  supabaseUrl: string;
  serviceRoleKey: string;
  /** Browser origins allowed to connect, e.g. https://aegis-apex.vercel.app */
  allowedOrigins: string[];
  port: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): RealtimeConfig {
  const problems: string[] = [];
  const supabaseUrl = env.SUPABASE_URL ?? '';
  const serviceRoleKey = env.SUPABASE_SERVICE_ROLE_KEY ?? '';
  const allowedOrigins = (env.ALLOWED_ORIGINS ?? '').split(',').map((o) => o.trim()).filter(Boolean);
  if (!/^https?:\/\//.test(supabaseUrl)) problems.push('SUPABASE_URL must be your Supabase project URL');
  if (!serviceRoleKey) problems.push('SUPABASE_SERVICE_ROLE_KEY must be set (server-side only)');
  if (!allowedOrigins.length) problems.push('ALLOWED_ORIGINS must list the dashboard URL(s), comma-separated');
  const port = Number(env.PORT ?? 3002);
  if (!Number.isInteger(port) || port <= 0) problems.push('PORT must be a positive integer');
  if (problems.length) throw new Error(`Invalid configuration:\n- ${problems.join('\n- ')}`);
  return { supabaseUrl, serviceRoleKey, allowedOrigins, port };
}
