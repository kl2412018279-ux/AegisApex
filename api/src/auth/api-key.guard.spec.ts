import { ExecutionContext, UnauthorizedException } from '@nestjs/common';
import { ApiKeyGuard, presentedKey } from './api-key.guard';

const KEY = 'correct-horse-battery-staple-123';
const guard = new ApiKeyGuard({ apiKey: KEY, orgId: '00000000-0000-0000-0000-000000000001', port: 0 });
const ctx = (headers: Record<string, string>) =>
  ({ switchToHttp: () => ({ getRequest: () => ({ headers }) }) }) as unknown as ExecutionContext;

describe('presentedKey', () => {
  it('reads x-api-key first, then a Bearer token', () => {
    expect(presentedKey({ headers: { 'x-api-key': 'a' } })).toBe('a');
    expect(presentedKey({ headers: { authorization: 'Bearer b' } })).toBe('b');
    expect(presentedKey({ headers: { authorization: 'Basic c' } })).toBeNull();
    expect(presentedKey({ headers: {} })).toBeNull();
  });
});

describe('ApiKeyGuard', () => {
  it('lets the right key through, in either header', () => {
    expect(guard.canActivate(ctx({ 'x-api-key': KEY }))).toBe(true);
    expect(guard.canActivate(ctx({ authorization: `Bearer ${KEY}` }))).toBe(true);
  });

  it('rejects a wrong, partial or missing key with 401', () => {
    expect(() => guard.canActivate(ctx({ 'x-api-key': 'wrong' }))).toThrow(UnauthorizedException);
    expect(() => guard.canActivate(ctx({ 'x-api-key': KEY.slice(0, -1) }))).toThrow(UnauthorizedException);
    expect(() => guard.canActivate(ctx({}))).toThrow(UnauthorizedException);
  });
});
