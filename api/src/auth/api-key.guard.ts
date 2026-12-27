// api/src/auth/api-key.guard.ts
// Every /v1 route needs the API key. Keys are compared as SHA-256 digests
// with timingSafeEqual, so the comparison takes the same time whatever the
// input and leaks nothing about the key through timing.
import { CanActivate, ExecutionContext, Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import { createHash, timingSafeEqual } from 'node:crypto';
import type { Request } from 'express';
import { API_CONFIG, ApiConfig } from '../config';

export function presentedKey(req: Pick<Request, 'headers'>): string | null {
  const header = req.headers['x-api-key'];
  if (typeof header === 'string' && header) return header;
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) return auth.slice('Bearer '.length).trim() || null;
  return null;
}

const digest = (value: string) => createHash('sha256').update(value).digest();

@Injectable()
export class ApiKeyGuard implements CanActivate {
  private readonly expected: Buffer;

  constructor(@Inject(API_CONFIG) config: ApiConfig) {
    this.expected = digest(config.apiKey);
  }

  canActivate(context: ExecutionContext): boolean {
    const key = presentedKey(context.switchToHttp().getRequest<Request>());
    if (!key || !timingSafeEqual(digest(key), this.expected)) {
      throw new UnauthorizedException('Missing or invalid API key');
    }
    return true;
  }
}
