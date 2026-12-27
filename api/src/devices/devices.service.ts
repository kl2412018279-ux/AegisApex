// api/src/devices/devices.service.ts
import { Inject, Injectable, NotFoundException } from '@nestjs/common';
import { API_CONFIG, ApiConfig } from '../config';
import { PrismaService } from '../prisma/prisma.service';

export const RISK_LEVELS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

/** The fields a device is returned with. Nothing secret is selectable here. */
export const DEVICE_FIELDS = {
  id: true,
  hostname: true,
  ipAddress: true,
  managementIp: true,
  vendor: true,
  netmikoType: true,
  connectionStatus: true,
  riskLevel: true,
  osVersion: true,
  isMock: true,
  lastSeenAt: true,
  updatedAt: true,
} as const;

const SCAN_FIELDS = { id: true, status: true, riskLevel: true, rulesEvaluated: true, summary: true, createdAt: true } as const;

@Injectable()
export class DevicesService {
  constructor(
    private readonly prisma: PrismaService,
    @Inject(API_CONFIG) private readonly config: ApiConfig
  ) {}

  list(options: { risk?: RiskLevel; limit: number }) {
    return this.prisma.device.findMany({
      where: { orgId: this.config.orgId, ...(options.risk ? { riskLevel: options.risk } : {}) },
      select: DEVICE_FIELDS,
      orderBy: { hostname: 'asc' },
      take: options.limit,
    });
  }

  async get(id: string) {
    const device = await this.prisma.device.findFirst({
      where: { id, orgId: this.config.orgId },
      select: { ...DEVICE_FIELDS, scans: { select: SCAN_FIELDS, orderBy: { createdAt: 'desc' }, take: 1 } },
    });
    if (!device) throw new NotFoundException('Device not found');
    const { scans, ...rest } = device;
    return { ...rest, latestScan: scans[0] ?? null };
  }

  async scans(id: string, limit: number) {
    await this.assertInOrg(id);
    return this.prisma.scan.findMany({
      where: { deviceId: id },
      select: SCAN_FIELDS,
      orderBy: { createdAt: 'desc' },
      take: limit,
    });
  }

  /** Device count per risk level, plus the total. */
  async summary() {
    const groups = await this.prisma.device.groupBy({
      by: ['riskLevel'],
      where: { orgId: this.config.orgId },
      _count: { _all: true },
    });
    const byRisk: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNASSESSED: 0 };
    let total = 0;
    for (const g of groups) {
      const level = g.riskLevel && (RISK_LEVELS as readonly string[]).includes(g.riskLevel) ? g.riskLevel : 'UNASSESSED';
      byRisk[level] += g._count._all;
      total += g._count._all;
    }
    return { total, byRisk };
  }

  /** 404 rather than 403 for another organization's device, so ids can't be probed. */
  private async assertInOrg(id: string): Promise<void> {
    const found = await this.prisma.device.count({ where: { id, orgId: this.config.orgId } });
    if (!found) throw new NotFoundException('Device not found');
  }
}
