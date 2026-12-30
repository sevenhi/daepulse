import type { AutoSafeReadiness, QualityPolicy } from '../../types/api';

export interface AutoSafeLoadState {
  policyOk: boolean;
  policy: QualityPolicy | null;
  policyError: string | null;
  readinessOk: boolean;
  readiness: AutoSafeReadiness | null;
  readinessError: string | null;
}

function errorMessage(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason || 'request failed');
}

// loadAutoSafeData fetches the admin policy and the read-only readiness summary
// independently. A 403/failure on the admin policy endpoint must never discard
// or hide the viewer-visible readiness summary (and vice versa).
export async function loadAutoSafeData(
  fetchPolicy: () => Promise<QualityPolicy>,
  fetchReadiness: () => Promise<AutoSafeReadiness>,
): Promise<AutoSafeLoadState> {
  const [policyResult, readinessResult] = await Promise.allSettled([
    Promise.resolve().then(fetchPolicy),
    Promise.resolve().then(fetchReadiness),
  ]);
  const policyOk = policyResult.status === 'fulfilled';
  const readinessOk = readinessResult.status === 'fulfilled';
  return {
    policyOk,
    policy: policyOk ? policyResult.value : null,
    policyError: policyOk ? null : errorMessage(policyResult.reason),
    readinessOk,
    readiness: readinessOk ? readinessResult.value : null,
    readinessError: readinessOk ? null : errorMessage(readinessResult.reason),
  };
}

// GET and PUT share one ordering domain, including mode switches.
export function policyRequestSequence() {
  let latest = 0;
  return () => {
    const id = ++latest;
    return () => id === latest;
  };
}
