// api/src/alerts/alerts.service.ts
import { Inject, Injectable } from '@nestjs/common';
import { API_CONFIG, ApiConfig } from '../config';
import { PrismaService } from '../prisma/prisma.service';

export const ALERT_STATUSES = ['pending', 'sent', 'failed', 'suppressed'] as const;
export type AlertStatus = (typeof ALERT_STATUSES)[number];

@Injectable()
export class AlertsService {
  constructor(
    private readonly prisma: PrismaService,
    @Inject(API_CONFIG) private readonly config: ApiConfig
  ) {}

  list(options: { status?: AlertStatus; limit: number }) {
    return this.prisma.alertEvent.findMany({
      where: { orgId: this.config.orgId, ...(options.status ? { status: options.status } : {}) },
      select: {
        id: true,
        deviceId: true,
        kind: true,
        severity: true,
        title: true,
        body: true,
        status: true,
        createdAt: true,
        sentAt: true,
        device: { select: { hostname: true } },
      },
      orderBy: { createdAt: 'desc' },
      take: options.limit,
    });
  }
}
