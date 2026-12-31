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
export const terminal = (phase: string) => ['completed', 'rolled_back', manual].includes(phase) || phase.startsWith('aborted_');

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

export class RequestFailure extends Error {
  constructor(public stage: 'prepare' | 'execute', public code = 0) { super(stage); }
}

export function operationID() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, '0')).join('');
}

// Bound both transport and response decoding. Even a transport which ignores
// abort must not progress from a late prepare response to an execution POST.
async function post(path: string, headers: Headers, id: string, timeout: number, body?: FormData) {
  const stage = path === 'prepare-token' ? 'prepare' : 'execute';
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => { controller.abort(); reject(new RequestFailure(stage)); }, timeout);
  });
  try {
    const request = async () => {
      const response = await fetch(root + path, {method:'POST', mode:'same-origin', redirect:'error',
        signal:controller.signal, headers:new Headers(headers), body});
      if (response.status !== (stage === 'prepare' ? 200 : 202)) throw new RequestFailure(stage, response.status);
      const data = await response.json();
      if (data.job_id !== id || (stage === 'prepare' && !data.confirm_token)) throw new RequestFailure(stage);
      return data;
    };
    return await Promise.race([request(), limit]);
  } catch (e) {
    throw e instanceof RequestFailure ? e : new RequestFailure(stage);
  } finally { clearTimeout(timer); }
}

export async function submit(action: Action, target: string, files: Files, confirm: () => boolean,
  remember: (id: string) => void, timeout?: number) {
  if (action === 'offline' && !complete(files)) return;
  if (!confirm()) return;
  const id = operationID();
  let body: FormData | undefined;
  if (action === 'offline') {
    const hash = await crypto.subtle.digest('SHA-256', await files.binary!.arrayBuffer());
    target = Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2, '0')).join('');
    body = new FormData();
    for (const key of ['binary', 'manifest', 'signature'] as const) body.append(key, files[key]!, key);
  }
  const headers = new Headers({'X-Upgrade-Request':'1','X-Upgrade-Action':action,
    'X-Upgrade-Target':target,'X-Operation-ID':id});
  const prepared = await post('prepare-token', headers, id, timeout ?? 15000);
  headers.set('X-Confirm-Token', prepared.confirm_token);
  remember(id);
  await post(action, headers, id, timeout ?? {upgrade:60000, offline:180000, rollback:30000}[action], body);
  return id;
}
