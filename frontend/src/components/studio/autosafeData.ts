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
  const pending = new Set<Promise<void>>();
  const begin = () => {
    const id = ++latest;
    return () => id === latest;
  };
  // Invalidate pre-write reads immediately. A read requested while a write
  // is outstanding must wait until the server has answered that write.
  const write = () => {
    const current = begin();
    let release!: () => void;
    const barrier = new Promise<void>(resolve => { release = resolve; });
    pending.add(barrier);
    return { current, finish: () => { pending.delete(barrier); release(); } };
  };
  const read = async () => {
    while (pending.size) await Promise.all(pending);
    return begin();
  };
  return Object.assign(begin, { read, write });
}

export async function refreshAfterCandidate(
  candidate: () => Promise<void>, refresh: () => Promise<void>,
) {
  await candidate();
  await refresh();
}

// A missing raw tier is the legacy empty tier. The generation must always
// come from a loaded policy, never from readiness or a guessed default.
export function evidencePreconditions(policy?: QualityPolicy | null) {
  const revision = policy?.auth_revision;
  const generation = policy?.evidence_generation;
  if (!policy || !revision || !Number.isSafeInteger(revision) || revision < 1 || !generation || !Number.isSafeInteger(generation) || generation < 1) {
    throw new Error('请刷新策略后再确认或启用自动托管。');
  }
  return {
    expected_evidence_tier: policy.evidence_tier ?? '',
    expected_evidence_generation: generation,
    expected_auth_revision: revision,
  };
}

export function modePayload(mode: 'manual' | 'auto_safe', policy: QualityPolicy | null, confirmed: boolean) {
  if (mode === 'manual') return { publish_mode: mode, ...evidencePreconditions(policy) };
  const builtin = policy?.evidence_tier === 'builtin_reachability';
  if (builtin && !confirmed) throw new Error('请先确认内置匿名可达性探测。');
  return {
    publish_mode: mode,
    ...evidencePreconditions(policy),
    ...(builtin ? { confirm_builtin_reachability: true } : {}),
  };
}
