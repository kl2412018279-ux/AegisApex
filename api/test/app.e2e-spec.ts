// End-to-end: the real Nest app against a real PostgreSQL built from the
// Supabase migrations (test/setup-db.sh). Needs DATABASE_URL.
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { AppModule } from '../src/app.module';
import { configureApp } from '../src/main';
import { PrismaService } from '../src/prisma/prisma.service';

const ORG = 'aaaaaaaa-0000-0000-0000-000000000001';
const OTHER_ORG = 'bbbbbbbb-0000-0000-0000-000000000002';
const DEV_HIGH = 'aaaaaaaa-1111-0000-0000-000000000001';
const DEV_LOW = 'aaaaaaaa-1111-0000-0000-000000000002';
const DEV_OTHER = 'bbbbbbbb-1111-0000-0000-000000000001';
const KEY = 'e2e-test-key-0123456789abcdef';

describe('AegisApex API (e2e)', () => {
  let app: INestApplication;
  let prisma: PrismaService;
  const auth = { 'x-api-key': KEY };

  beforeAll(async () => {
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required for the e2e tests');
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule.register({ apiKey: KEY, orgId: ORG, port: 0 })],
    }).compile();
    app = configureApp(moduleRef.createNestApplication());
    await app.init();
    prisma = app.get(PrismaService);

    await prisma.$executeRawUnsafe(`truncate public.organizations, public.devices, public.configurations, public.scans, public.alert_events cascade`);
    await prisma.$executeRawUnsafe(`insert into public.organizations (id, name) values ('${ORG}', 'Mine'), ('${OTHER_ORG}', 'Other')`);
    await prisma.$executeRawUnsafe(`
      insert into public.devices (id, org_id, hostname, vendor, risk_level, ssh_user, ssh_pass, last_config, is_mock) values
        ('${DEV_HIGH}', '${ORG}', 'core-rtr-1', 'Cisco', 'HIGH', 'admin', 'TOP-SECRET-PASSWORD', 'enable secret 5 xyz', true),
        ('${DEV_LOW}', '${ORG}', 'access-sw-2', 'Aruba', 'LOW', null, null, null, true),
        ('${DEV_OTHER}', '${OTHER_ORG}', 'not-yours', 'Cisco', 'CRITICAL', null, null, null, true)`);
    await prisma.$executeRawUnsafe(`insert into public.configurations (id, device_id, raw_config) values ('cccccccc-0000-0000-0000-000000000001', '${DEV_HIGH}', 'hostname core-rtr-1')`);
    await prisma.$executeRawUnsafe(`
      insert into public.scans (id, device_id, configuration_id, status, risk_level, rules_evaluated, created_at) values
        ('dddddddd-0000-0000-0000-000000000001', '${DEV_HIGH}', 'cccccccc-0000-0000-0000-000000000001', 'completed', 'MEDIUM', 19, now() - interval '1 day'),
        ('dddddddd-0000-0000-0000-000000000002', '${DEV_HIGH}', 'cccccccc-0000-0000-0000-000000000001', 'completed', 'HIGH', 19, now())`);
    await prisma.$executeRawUnsafe(`
      insert into public.alert_events (org_id, device_id, kind, severity, title, status) values
        ('${ORG}', '${DEV_HIGH}', 'risky_change', 'HIGH', 'Telnet enabled', 'pending'),
        ('${OTHER_ORG}', '${DEV_OTHER}', 'risky_change', 'CRITICAL', 'Not yours', 'pending')`);
  });

  afterAll(async () => {
    await app?.close();
  });

  it('GET /health is public and reports the database as up', async () => {
    const res = await request(app.getHttpServer()).get('/health').expect(200);
    expect(res.body).toEqual({ status: 'ok', database: 'up' });
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  it('rejects requests without a valid API key', async () => {
    await request(app.getHttpServer()).get('/v1/devices').expect(401);
    await request(app.getHttpServer()).get('/v1/devices').set('x-api-key', 'wrong').expect(401);
  });

  it('lists only this organization\'s devices, without any credentials', async () => {
    const res = await request(app.getHttpServer()).get('/v1/devices').set(auth).expect(200);
    expect(res.body.map((d: { hostname: string }) => d.hostname)).toEqual(['access-sw-2', 'core-rtr-1']);
    const raw = JSON.stringify(res.body);
    expect(raw).not.toContain('TOP-SECRET-PASSWORD');
    expect(raw).not.toMatch(/ssh|last_?config|enable secret/i);
  });

  it('filters by risk and validates query parameters', async () => {
    const res = await request(app.getHttpServer()).get('/v1/devices?risk=HIGH').set(auth).expect(200);
    expect(res.body).toHaveLength(1);
    await request(app.getHttpServer()).get('/v1/devices?risk=BANANA').set(auth).expect(400);
    await request(app.getHttpServer()).get('/v1/devices?limit=0').set(auth).expect(400);
    await request(app.getHttpServer()).get('/v1/devices?limit=9999').set(auth).expect(400);
  });

  it('returns one device with its latest scan', async () => {
    const res = await request(app.getHttpServer()).get(`/v1/devices/${DEV_HIGH}`).set(auth).expect(200);
    expect(res.body).toMatchObject({ hostname: 'core-rtr-1', riskLevel: 'HIGH', latestScan: { riskLevel: 'HIGH', rulesEvaluated: 19 } });
  });

  it('answers 404 for another organization\'s device and 400 for a malformed id', async () => {
    await request(app.getHttpServer()).get(`/v1/devices/${DEV_OTHER}`).set(auth).expect(404);
    await request(app.getHttpServer()).get(`/v1/devices/${DEV_OTHER}/scans`).set(auth).expect(404);
    await request(app.getHttpServer()).get('/v1/devices/not-a-uuid').set(auth).expect(400);
  });

  it('lists scans newest first', async () => {
    const res = await request(app.getHttpServer()).get(`/v1/devices/${DEV_HIGH}/scans`).set(auth).expect(200);
    expect(res.body.map((s: { riskLevel: string }) => s.riskLevel)).toEqual(['HIGH', 'MEDIUM']);
  });

  it('summarizes devices per risk level for this organization only', async () => {
    const res = await request(app.getHttpServer()).get('/v1/devices/summary').set(auth).expect(200);
    expect(res.body).toEqual({ total: 2, byRisk: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 1, UNASSESSED: 0 } });
  });

  it('lists this organization\'s alerts with the device hostname', async () => {
    const res = await request(app.getHttpServer()).get('/v1/alerts?status=pending').set(auth).expect(200);
    expect(res.body).toHaveLength(1);
    expect(res.body[0]).toMatchObject({ title: 'Telnet enabled', severity: 'HIGH', device: { hostname: 'core-rtr-1' } });
    await request(app.getHttpServer()).get('/v1/alerts?status=nope').set(auth).expect(400);
  });
});
