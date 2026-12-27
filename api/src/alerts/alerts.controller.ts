// api/src/alerts/alerts.controller.ts
import { Controller, DefaultValuePipe, Get, ParseEnumPipe, ParseIntPipe, Query, UseGuards } from '@nestjs/common';
import { ApiKeyGuard } from '../auth/api-key.guard';
import { LimitPipe } from '../limit.pipe';
import { ALERT_STATUSES, AlertStatus, AlertsService } from './alerts.service';

const StatusEnum = Object.fromEntries(ALERT_STATUSES.map((s) => [s, s])) as Record<AlertStatus, AlertStatus>;

@Controller('alerts')
@UseGuards(ApiKeyGuard)
export class AlertsController {
  constructor(private readonly alerts: AlertsService) {}

  @Get()
  list(
    @Query('status', new ParseEnumPipe(StatusEnum, { optional: true })) status: AlertStatus | undefined,
    @Query('limit', new DefaultValuePipe(50), ParseIntPipe, new LimitPipe(200)) limit: number
  ) {
    return this.alerts.list({ status, limit });
  }
}
