import { NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { DEVICE_FIELDS, DevicesService } from './devices.service';

const ORG = '00000000-0000-0000-0000-000000000001';

function makeService() {
  const prisma = {
    device: { findMany: jest.fn().mockResolvedValue([]), findFirst: jest.fn(), count: jest.fn(), groupBy: jest.fn() },
    scan: { findMany: jest.fn().mockResolvedValue([]) },
  };
  const service = new DevicesService(prisma as unknown as PrismaService, { apiKey: 'x', orgId: ORG, port: 0 });
  return { service, prisma };
}

describe('DevicesService', () => {
  it('scopes the device list to the configured organization and filters by risk', async () => {
    const { service, prisma } = makeService();
    await service.list({ risk: 'HIGH', limit: 10 });
    expect(prisma.device.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { orgId: ORG, riskLevel: 'HIGH' }, take: 10 })
    );
  });

  it('never selects credential or configuration fields', () => {
    const fields = Object.keys(DEVICE_FIELDS).join(' ');
    expect(fields).not.toMatch(/pass|secret|key|config/i);
  });

  it('returns 404 for a device outside the organization', async () => {
    const { service, prisma } = makeService();
    prisma.device.findFirst.mockResolvedValue(null);
    await expect(service.get('11111111-1111-1111-1111-111111111111')).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma.device.findFirst).toHaveBeenCalledWith(expect.objectContaining({ where: { id: '11111111-1111-1111-1111-111111111111', orgId: ORG } }));
  });

  it('checks the organization before listing scans', async () => {
    const { service, prisma } = makeService();
    prisma.device.count.mockResolvedValue(0);
    await expect(service.scans('11111111-1111-1111-1111-111111111111', 5)).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma.scan.findMany).not.toHaveBeenCalled();
  });

  it('counts devices per risk level and puts unknown levels under UNASSESSED', async () => {
    const { service, prisma } = makeService();
    prisma.device.groupBy.mockResolvedValue([
      { riskLevel: 'HIGH', _count: { _all: 3 } },
      { riskLevel: null, _count: { _all: 1 } },
      { riskLevel: 'weird', _count: { _all: 2 } },
    ]);
    await expect(service.summary()).resolves.toEqual({
      total: 6,
      byRisk: { CRITICAL: 0, HIGH: 3, MEDIUM: 0, LOW: 0, UNASSESSED: 3 },
    });
  });
});
