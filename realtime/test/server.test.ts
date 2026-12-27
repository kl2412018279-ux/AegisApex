// Runs the real Express + Socket.IO server with real socket.io-client
// connections. Supabase is replaced by a fake authenticator.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { io as connect, Socket } from 'socket.io-client';
import type { Authenticator } from '../src/auth';
import { createRealtimeServer, RealtimeServer } from '../src/server';

const users: Record<string, { userId: string; orgIds: string[] }> = {
  'token-a': { userId: 'user-a', orgIds: ['org-a'] },
  'token-b': { userId: 'user-b', orgIds: ['org-b'] },
};
const authenticator: Authenticator = { authenticate: async (token) => users[token] ?? null };

let server: RealtimeServer;
let url: string;
const sockets: Socket[] = [];

before(async () => {
  server = createRealtimeServer({ authenticator, allowedOrigins: ['http://localhost'] });
  await new Promise<void>((resolve) => server.httpServer.listen(0, '127.0.0.1', resolve));
  url = `http://127.0.0.1:${(server.httpServer.address() as AddressInfo).port}`;
});

after(async () => {
  sockets.forEach((s) => s.close());
  await server.close();
});

function open(token?: string): Socket {
  const socket = connect(url, { auth: token ? { token } : {}, transports: ['websocket'], reconnection: false });
  sockets.push(socket);
  return socket;
}

const once = <T>(socket: Socket, event: string) => new Promise<T>((resolve) => socket.once(event, resolve));

test('GET /health answers without authentication', async () => {
  const res = await fetch(`${url}/health`);
  assert.equal(res.status, 200);
  assert.equal(((await res.json()) as { status: string }).status, 'ok');
  assert.equal(res.headers.get('x-powered-by'), null);
});

test('connections without a valid token are refused', async () => {
  const noToken = await once<Error>(open(), 'connect_error');
  assert.equal(noToken.message, 'unauthorized');
  const badToken = await once<Error>(open('forged'), 'connect_error');
  assert.equal(badToken.message, 'unauthorized');
});

test('updates reach only the organization they belong to, without secret fields', async () => {
  const a = open('token-a');
  const b = open('token-b');
  assert.deepEqual(await once(a, 'ready'), { organizations: 1 });
  await once(b, 'ready');

  let leaked = false;
  b.on('device:update', () => (leaked = true));
  const received = once<Record<string, unknown>>(a, 'device:update');
  assert.equal(server.publishDevice({ id: 'd1', org_id: 'org-a', hostname: 'core-rtr-1', connection_status: 'unreachable', ssh_pass: 'TOP-SECRET' }), true);

  assert.deepEqual(await received, { id: 'd1', hostname: 'core-rtr-1', connection_status: 'unreachable' });
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(leaked, false);
});

test('job updates are delivered to the device\'s organization', async () => {
  const b = open('token-b');
  await once(b, 'ready');
  const received = once<Record<string, unknown>>(b, 'job:update');
  server.publishJob({ id: 'j1', device_id: 'd9', kind: 'collect', status: 'succeeded' }, 'org-b');
  assert.deepEqual(await received, { id: 'j1', device_id: 'd9', kind: 'collect', status: 'succeeded' });
});
