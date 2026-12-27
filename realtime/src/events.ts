// realtime/src/events.ts
// Database rows are turned into events through an allowlist, so a column
// added later (or a credential column) is never broadcast by accident.

type Row = Record<string, unknown>;

export const DEVICE_FIELDS = [
  'id',
  'hostname',
  'connection_status',
  'risk_level',
  'os_version',
  'last_seen_at',
  'last_collection_error',
  'next_collection_at',
  'updated_at',
] as const;

export const JOB_FIELDS = ['id', 'device_id', 'kind', 'status', 'error', 'created_at', 'started_at', 'finished_at'] as const;

function pick(row: Row, fields: readonly string[]): Row {
  const out: Row = {};
  for (const f of fields) if (f in row) out[f] = row[f];
  if (typeof out.error === 'string') out.error = out.error.slice(0, 300);
  return out;
}

export interface OrgEvent {
  orgId: string;
  payload: Row;
}

export function toDeviceEvent(row: Row | null | undefined): OrgEvent | null {
  if (!row || typeof row.org_id !== 'string' || typeof row.id !== 'string') return null;
  return { orgId: row.org_id, payload: pick(row, DEVICE_FIELDS) };
}

export function toJobEvent(row: Row | null | undefined, orgId: string | null): OrgEvent | null {
  if (!row || !orgId || typeof row.id !== 'string') return null;
  return { orgId, payload: pick(row, JOB_FIELDS) };
}
