export type Action = 'upgrade' | 'offline' | 'rollback';
export type Files = Partial<Record<'binary' | 'manifest' | 'signature', File>>;
export type Status = {
  execution_enabled: boolean;
  trust_anchor_configured: boolean;
  phase: string;
  job_id: string;
  manual_recovery_hint?: string;
  available_backups: { backup_id: string; version: string; created_at: string; sha256_prefix: string }[];
};

const root = '/api/system/upgrade/';
export const manual = 'failed_manual_required';
const terminal = (phase: string) => ['completed', 'rolled_back', manual].includes(phase) || phase.startsWith('aborted_');
export const retain = (old: Status | undefined, next: Status) => old?.phase === manual ? old : next;

export function reason(s?: Status) {
  if (!s) return '未能确认升级权限，操作已禁用。';
  if (s.phase === manual) return '需要人工恢复，禁止再次提交。';
  if (s.execution_enabled !== true) return '此构建未开放升级执行。' + (s.trust_anchor_configured ? '' : '尚未配置签名公钥。');
  if (s.trust_anchor_configured !== true) return '尚未配置签名公钥。';
  if (s.phase !== 'idle' && !terminal(s.phase)) return '任务尚未结束，已暂停新操作。';
  return '';
}

export function complete(files: Files) {
  return !!files.binary?.size && !!files.manifest?.size && !!files.signature?.size &&
    files.binary.size <= 64 * 1024 ** 2 && files.manifest.size <= 65536 && files.signature.size <= 4096;
}

export async function status(job = '', signal?: AbortSignal): Promise<Status> {
  const response = await fetch(root + 'status' + (job ? '?job_id=' + encodeURIComponent(job) : ''), {
    signal, cache: 'no-store', redirect: 'error', mode: 'same-origin',
  });
  if (!response.ok) throw Error('status');
  const data: Status = await response.json();
  if (job && data.job_id !== job && data.phase !== manual) throw Error('job');
  return data;
}

export async function submit(action: Action, target: string, files: Files, confirm: () => boolean,
  remember: (id: string) => void) {
  if (action === 'offline' && !complete(files)) return;
  if (!confirm()) return;
  let body: FormData | undefined;
  if (action === 'offline') {
    const hash = await crypto.subtle.digest('SHA-256', await files.binary!.arrayBuffer());
    target = Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2, '0')).join('');
    body = new FormData();
    for (const key of ['binary', 'manifest', 'signature'] as const) body.append(key, files[key]!, key);
  }
  const headers = new Headers({'X-Upgrade-Request':'1','X-Upgrade-Action':action,'X-Upgrade-Target':target});
  const post = (path: string, payload?: FormData) => fetch(root + path, {
    method:'POST', mode:'same-origin', redirect:'error', headers: new Headers(headers), body:payload,
  });
  const prepared = await post('prepare-token');
  if (!prepared.ok) throw Error('prepare');
  const {confirm_token, job_id} = await prepared.json();
  if (!confirm_token || !job_id) throw Error('prepare');
  remember(job_id);
  headers.set('X-Confirm-Token', confirm_token);
  const response = await post(action, body);
  if (response.status !== 202 || (await response.json()).job_id !== job_id) throw Error('submit');
  return job_id as string;
}

export async function poll(job: string, show: (s: Status) => void, now = () => performance.now(),
  sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)), read = status) {
  const until = now() + 60000;
  let delay = 1000;
  while (now() < until) {
    await sleep(Math.min(delay, until - now()));
    const left = until - now();
    if (left <= 0) break;
    try {
      const s = await read(job, AbortSignal.timeout(Math.ceil(left)));
      if (s.phase === manual) { show(s); return true; }
      if (now() >= until) break;
      show(s);
      if (terminal(s.phase)) return true;
      delay = 1000;
    } catch {
      delay = Math.min(4000, delay * 2);
    }
  }
  return false;
}
