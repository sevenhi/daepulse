import { useEffect, useState } from 'react';
import { complete, manual, poll, reason, retain, status, submit, type Action, type Files, type Status } from './upgradeFlow';

const labels = {upgrade:'在线升级', offline:'离线升级', rollback:'回滚面板'};
const button = 'rounded-lg border px-3 py-2 font-semibold disabled:opacity-40 disabled:cursor-not-allowed';
const input = 'min-w-0 rounded-lg border bg-transparent p-2';

export function RecoveryAlert({state}: {state: Status}) {
  return <div role="alert" className="rounded-lg bg-red-50 p-3 font-semibold text-red-800">
    需要人工恢复。{state.manual_recovery_hint || '请联系管理员核验备份和面板健康。'}
  </div>;
}

export function UpgradeControls({canCheck}: {canCheck:boolean}) {
  const [state, set] = useState<Status>();
  const [files, setFiles] = useState<Files>({});
  const [digest, setDigest] = useState('');
  const [backup, setBackup] = useState('');
  const [job, setJob] = useState('');
  const [busy, setBusy] = useState(false);
  const [unknown, setUnknown] = useState(false);
  const [message, setMessage] = useState('');
  const show = (s:Status) => set(old => retain(old, s));
  useEffect(() => {
    if (!canCheck) return;
    const abort = new AbortController();
    status('', abort.signal).then(s => {
      if (!abort.signal.aborted) { show(s); setJob(s.job_id); }
    }).catch(() => {});
    return () => abort.abort();
  }, [canCheck]);
  const why = canCheck ? reason(state) : '需要管理员权限。';
  const locked = busy || unknown || !!why;
  async function run(action:Action) {
    if (locked) return;
    setBusy(true);
    setMessage('');
    let pending = '';
    try {
      const id = await submit(action, action === 'rollback' ? backup : digest, files,
        () => window.confirm('确认' + labels[action] + '？仅重启 DaePulse 面板，不操作 dae。失败时自动回滚，回滚失败须人工恢复。'),
        id => { pending = id; setJob(id); });
      if (id) setUnknown(!await poll(id, show));
    } catch {
      if (pending) setUnknown(true);
      else setMessage('无法准备升级，请检查材料和管理员权限。');
    } finally { setBusy(false); }
  }
  async function recover() {
    setBusy(true);
    try { show(await status(job, AbortSignal.timeout(10000))); setUnknown(false); }
    catch { setUnknown(true); }
    finally { setBusy(false); }
  }
  return <div className="space-y-3 border-t pt-4 text-xs">
    <h3 className="text-sm font-semibold">面板升级与恢复</h3>
    {state?.phase === manual ? <RecoveryAlert state={state} /> : <p role="status">{unknown ? '结果未知，请按任务编号只读查询。' : message || why || '仅重启面板，不操作 dae。'}</p>}
    {job && <div className="flex flex-wrap items-center gap-2">
      <code className="break-all">{job}</code><span>{!unknown && state?.job_id === job ? state.phase : null}</span>
      <button type="button" disabled={busy || state?.phase === manual} className={button} onClick={recover}>只读查询结果</button>
    </div>}
    <div className="flex flex-wrap gap-2">
      <input aria-label="目标 SHA-256" placeholder="目标 ELF 的 SHA-256" disabled={locked} className={input+' grow'} value={digest} onChange={e=>setDigest(e.target.value.trim())}/>
      <button type="button" className={button} disabled={locked || !/^[a-f0-9]{64}$/.test(digest)} onClick={()=>run('upgrade')}>{labels.upgrade}</button>
    </div>
    <div className="flex flex-wrap gap-2">
      <select aria-label="可用备份" disabled={locked} value={backup} className={input+' grow'} onChange={e=>setBackup(e.target.value)}>
        <option value="">选择已验证备份</option>
        {state?.available_backups.map(b=><option key={b.backup_id} value={b.backup_id}>{b.version} · {b.created_at} · {b.sha256_prefix}</option>)}
      </select>
      <button type="button" className={button} disabled={locked || !state?.available_backups.some(b => b.backup_id === backup)} onClick={()=>run('rollback')}>{labels.rollback}</button>
    </div>
    <details><summary className="cursor-pointer">离线安装包 · 须提供全部三件材料</summary>
      <div className="my-3 grid gap-3 sm:grid-cols-3">
        {([['binary','ELF · 64 MiB'],['manifest','release-manifest.json · 64 KiB'],['signature','release-manifest.json.sig · 4 KiB']] as const).map(([key,label])=>
          <label key={key}>{label}<input className="mt-1 block w-full" type="file" disabled={locked} onChange={e=>setFiles({...files,[key]:e.target.files?.[0]})}/></label>)}
      </div>
      <button type="button" className={button} disabled={locked || !complete(files)} onClick={()=>run('offline')}>{labels.offline}</button>
    </details>
  </div>;
}
