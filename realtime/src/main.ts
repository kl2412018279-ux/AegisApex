// realtime/src/main.ts
import { createClient } from '@supabase/supabase-js';
import { supabaseAuthenticator } from './auth';
import { loadConfig } from './config';
import { createRealtimeServer } from './server';
import { subscribeToChanges } from './source';

function main(): void {
  const config = loadConfig();
  const admin = createClient(config.supabaseUrl, config.serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const server = createRealtimeServer({ authenticator: supabaseAuthenticator(admin), allowedOrigins: config.allowedOrigins });
  const channel = subscribeToChanges(admin, server);
  server.httpServer.listen(config.port, () => console.log(`AegisApex realtime listening on port ${config.port}`));

  const shutdown = async () => {
    await admin.removeChannel(channel);
    await server.close();
    process.exit(0);
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

try {
  main();
} catch (err) {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
}
