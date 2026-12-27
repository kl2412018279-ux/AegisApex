// api/src/devices/devices.controller.ts
import { Controller, DefaultValuePipe, Get, Param, ParseEnumPipe, ParseIntPipe, ParseUUIDPipe, Query, UseGuards } from '@nestjs/common';
import { ApiKeyGuard } from '../auth/api-key.guard';
import { DevicesService, RISK_LEVELS, RiskLevel } from './devices.service';
import { LimitPipe } from '../limit.pipe';

const RiskEnum = Object.fromEntries(RISK_LEVELS.map((r) => [r, r])) as Record<RiskLevel, RiskLevel>;

@Controller('devices')
@UseGuards(ApiKeyGuard)
export class DevicesController {
  constructor(private readonly devices: DevicesService) {}

  @Get()
  list(
    @Query('risk', new ParseEnumPipe(RiskEnum, { optional: true })) risk: RiskLevel | undefined,
    @Query('limit', new DefaultValuePipe(100), ParseIntPipe, new LimitPipe(500)) limit: number
  ) {
    return this.devices.list({ risk, limit });
  }

  @Get('summary')
  summary() {
    return this.devices.summary();
  }

  @Get(':id')
  get(@Param('id', ParseUUIDPipe) id: string) {
    return this.devices.get(id);
  }

  @Get(':id/scans')
  scans(
    @Param('id', ParseUUIDPipe) id: string,
    @Query('limit', new DefaultValuePipe(20), ParseIntPipe, new LimitPipe(100)) limit: number
  ) {
    return this.devices.scans(id, limit);
  }
}
