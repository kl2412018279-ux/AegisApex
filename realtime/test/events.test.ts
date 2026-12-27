import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toDeviceEvent, toJobEvent } from '../src/events';
import { loadConfig } from '../src/config';

test('device events keep only allowlisted fields', () => {
  const event = toDeviceEvent({
    id: 'd1', org_id: 'org-a', hostname: 'core-rtr-1', risk_level: 'HIGH',
    ssh_pass: 'TOP-SECRET', ssh_host_key: 'AAAA', last_config: 'enable secret 5 x',
  });
  assert.equal(event?.orgId, 'org-a');
  assert.deepEqual(event?.payload, { id: 'd1', hostname: 'core-rtr-1', risk_level: 'HIGH' });
});

test('events without an organization are dropped', () => {
  assert.equal(toDeviceEvent({ id: 'd1', hostname: 'x' }), null);
  assert.equal(toDeviceEvent(null), null);
  assert.equal(toJobEvent({ id: 'j1' }, null), null);
});

test('job errors are truncated', () => {
  const event = toJobEvent({ id: 'j1', status: 'failed', error: 'x'.repeat(1000), payload: { secret: 1 } }, 'org-a');
  assert.equal((event?.payload.error as string).length, 300);
  assert.equal('payload' in (event?.payload ?? {}), false);
});

test('config refuses to start without its settings', () => {
  assert.throws(() => loadConfig({}), /SUPABASE_URL[\s\S]*SUPABASE_SERVICE_ROLE_KEY[\s\S]*ALLOWED_ORIGINS/);
  assert.deepEqual(
    loadConfig({ SUPABASE_URL: 'https://x.supabase.co', SUPABASE_SERVICE_ROLE_KEY: 'k', ALLOWED_ORIGINS: 'https://a.app, https://b.app' }).allowedOrigins,
    ['https://a.app', 'https://b.app']
  );
});
