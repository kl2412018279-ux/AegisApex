// api/src/app.module.ts
import { DynamicModule, Module } from '@nestjs/common';
import { AlertsController } from './alerts/alerts.controller';
import { AlertsService } from './alerts/alerts.service';
import { ApiKeyGuard } from './auth/api-key.guard';
import { API_CONFIG, ApiConfig } from './config';
import { DevicesController } from './devices/devices.controller';
import { DevicesService } from './devices/devices.service';
import { HealthController } from './health.controller';
import { PrismaService } from './prisma/prisma.service';

@Module({})
export class AppModule {
  static register(config: ApiConfig): DynamicModule {
    return {
      module: AppModule,
      controllers: [HealthController, DevicesController, AlertsController],
      providers: [{ provide: API_CONFIG, useValue: config }, PrismaService, ApiKeyGuard, DevicesService, AlertsService],
    };
  }
}
