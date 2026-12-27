// api/src/main.ts
import 'reflect-metadata';
import { INestApplication, Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { ApiConfig, loadConfig } from './config';

/** Shared by main() and the e2e tests so both run the same app. */
export function configureApp(app: INestApplication): INestApplication {
  app.setGlobalPrefix('v1', { exclude: ['health'] });
  app.getHttpAdapter().getInstance().disable('x-powered-by');
  app.enableShutdownHooks();
  return app;
}

export async function bootstrap(config: ApiConfig = loadConfig()): Promise<INestApplication> {
  const app = configureApp(await NestFactory.create(AppModule.register(config)));
  await app.listen(config.port);
  Logger.log(`AegisApex API listening on port ${config.port}`, 'Bootstrap');
  return app;
}

if (require.main === module) {
  bootstrap().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  });
}
