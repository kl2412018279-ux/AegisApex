// dashboard/app/api/cron/process/route.ts
// Background processing: every 5 minutes from .github/workflows/cron.yml,
// plus a daily Vercel cron (Hobby plans allow only daily schedules):
// change tracking on new snapshots, remediation verification, alert delivery.
import { NextRequest, NextResponse } from 'next/server';
import { requireCron } from '@/lib/auth';
import { errorMessage, routeError } from '@/lib/http';
import { getSupabaseAdmin } from '@/lib/supabase';
import { processNewConfigurations, verifyAppliedRemediations } from '@/lib/processing';
import { dispatchPendingAlerts } from '@/lib/alerts';

export const dynamic = 'force-dynamic';
export const maxDuration = 60;

// Each step runs on its own so one failing step (for example a Supabase
// error in alert delivery) doesn't stop the others. The caller has already
// proved it holds CRON_SECRET, so failures are reported with their real
// message, which then shows up in the GitHub Actions log.
async function step<T>(name: string, errors: Record<string, string>, fn: () => Promise<T>): Promise<T | null> {
  try {
    return await fn();
  } catch (err) {
    errors[name] = errorMessage(err);
    console.error(`[-] cron/process step ${name} failed:`, err);
    return null;
  }
}

export async function GET(req: NextRequest) {
  try {
    requireCron(req);
    const admin = getSupabaseAdmin();
    const errors: Record<string, string> = {};
    const configurationsDiffed = await step('configurations', errors, () => processNewConfigurations(admin));
    const remediationsVerified = await step('remediations', errors, () => verifyAppliedRemediations(admin));
    const alerts = await step('alerts', errors, () => dispatchPendingAlerts(admin));
    const rateLimitRowsPruned = await step('rateLimits', errors, async () => {
      const { data, error } = await admin.rpc('prune_rate_limit_hits');
      if (error) throw error;
      return data ?? null;
    });
    const ok = Object.keys(errors).length === 0;
    return NextResponse.json(
      { success: ok, configurationsDiffed, remediationsVerified, alerts, rateLimitRowsPruned, ...(ok ? {} : { errors }) },
      { status: ok ? 200 : 500 }
    );
  } catch (err) {
    return routeError(err, 'GET /api/cron/process');
  }
}
