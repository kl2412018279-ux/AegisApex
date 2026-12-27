// realtime/src/auth.ts
// A browser connects with its Supabase access token. Supabase checks the
// token; the user's org memberships decide which rooms the socket joins.
import type { SupabaseClient } from '@supabase/supabase-js';

export interface Identity {
  userId: string;
  orgIds: string[];
}

export interface Authenticator {
  authenticate(token: string): Promise<Identity | null>;
}

export function supabaseAuthenticator(admin: SupabaseClient): Authenticator {
  return {
    async authenticate(token) {
      const { data, error } = await admin.auth.getUser(token);
      if (error || !data.user) return null;
      const { data: rows, error: rowsError } = await admin.from('org_members').select('org_id').eq('user_id', data.user.id);
      if (rowsError) throw rowsError;
      return { userId: data.user.id, orgIds: (rows ?? []).map((r: { org_id: string }) => r.org_id) };
    },
  };
}
