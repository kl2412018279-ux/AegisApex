// realtime/src/source.ts
// Listens to Supabase's change feed for devices and agent_jobs (both are in
// the supabase_realtime publication) and forwards each change to the right
// organization's room.
import type { SupabaseClient } from '@supabase/supabase-js';
import type { RealtimeServer } from './server';

const ORG_CACHE_MS = 5 * 60 * 1000;

export function deviceOrgLookup(admin: SupabaseClient, now: () => number = Date.now) {
  const cache = new Map<string, { orgId: string | null; at: number }>();
  return async (deviceId: unknown): Promise<string | null> => {
    if (typeof deviceId !== 'string') return null;
    const hit = cache.get(deviceId);
    if (hit && now() - hit.at < ORG_CACHE_MS) return hit.orgId;
    const { data } = await admin.from('devices').select('org_id').eq('id', deviceId).maybeSingle();
    const orgId = (data as { org_id?: string } | null)?.org_id ?? null;
    cache.set(deviceId, { orgId, at: now() });
    return orgId;
  };
}

export function subscribeToChanges(admin: SupabaseClient, server: RealtimeServer, log: (msg: string) => void = console.log) {
  const orgOf = deviceOrgLookup(admin);
  return admin
    .channel('aegis-realtime-bridge')
    .on('postgres_changes', { event: '*', schema: 'public', table: 'devices' }, (change) => {
      server.publishDevice(change.new as Record<string, unknown>);
    })
    .on('postgres_changes', { event: '*', schema: 'public', table: 'agent_jobs' }, async (change) => {
      const row = change.new as Record<string, unknown>;
      server.publishJob(row, await orgOf(row?.device_id));
    })
    .subscribe((status) => log(`Supabase change feed: ${status}`));
}
