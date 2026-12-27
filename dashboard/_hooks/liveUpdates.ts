// dashboard/_hooks/liveUpdates.ts
// Live device updates for the inventory. With NEXT_PUBLIC_REALTIME_URL set,
// they come from the Socket.IO service in realtime/; otherwise straight from
// Supabase Realtime, as before.
import { useEffect } from 'react';
import type { Socket } from 'socket.io-client';
import { supabase } from '@/lib/supabase';

const FINISHED_JOB = new Set(['succeeded', 'failed', 'cancelled']);

export function useLiveDeviceUpdates(onChange: () => void): void {
  useEffect(() => {
    const url = process.env.NEXT_PUBLIC_REALTIME_URL;

    if (!url) {
      const channel = supabase
        .channel('devices-live')
        .on('postgres_changes', { event: 'UPDATE', schema: 'public', table: 'devices' }, () => onChange())
        .subscribe();
      return () => {
        supabase.removeChannel(channel);
      };
    }

    let socket: Socket | null = null;
    let cancelled = false;
    import('socket.io-client').then(({ io }) => {
      if (cancelled) return;
      socket = io(url, {
        transports: ['websocket'],
        // A function, so every reconnect sends the current (refreshed) token.
        auth: (cb) => {
          supabase.auth.getSession().then(({ data }) => cb({ token: data.session?.access_token ?? '' }));
        },
      });
      socket.on('device:update', () => onChange());
      socket.on('job:update', (job: { status?: string }) => {
        if (job?.status && FINISHED_JOB.has(job.status)) onChange();
      });
      socket.on('connect_error', (err) => console.warn('[realtime] connection refused:', err.message));
    });
    return () => {
      cancelled = true;
      socket?.close();
    };
  }, [onChange]);
}
