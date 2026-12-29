import { useEffect, useState, useRef } from 'react';
import { ChevronLeft, ShieldCheck, RotateCcw } from 'lucide-react';
import { apiFetch } from '../api/client';
import { labels, type Draft, type Service } from './routing';

interface SnapshotMeta {
  id: string;
  at: string;
  base: string;
  published: string;
  rollback_token?: string;
  summary?: string;
}
interface Review {
  enabled: boolean;
  mode?: string;
  base?: string;
  revision?: string;
  rollback?: string;
  history?: SnapshotMeta[];
  diff?: string[];
  message?: string;
}
const path = '/api/studio/routing/';
export default function RoutingReview({
  custom,
  transfer,
  admin,

  onBack,
}: {
  custom?: boolean;
  transfer?: { draft: Draft; services: Service[] };
  admin: boolean;

  onBack: () => void;
}) {
  const [status, setStatus] = useState<Review>();
  const [selected, setSelected] = useState<string[]>([]);
  const [preview, setPreview] = useState<Review>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  useEffect(() => {
    window.scrollTo(0, 0);
    if (!admin) return;
    const c = new AbortController();
    apiFetch<Review>(path + 'status', { signal: c.signal })
      .then(setStatus)
      .catch((e) => {
        if (!c.signal.aborted) setError(e.message);
      });
    return () => c.abort();
  }, [admin]);
  const result = useRef<HTMLElement>(null);
  useEffect(() => {
    if (preview || error) {
      result.current?.focus({ preventScroll: true });
      result.current?.scrollIntoView({ block: 'nearest' });
    }
  }, [preview, error]);
  const draft = transfer?.draft;
  const count = [draft?.allow, draft?.deny, draft?.malware].flatMap(
    (v) => v?.split(/[,，\s]+/).filter(Boolean) ?? [],
  ).length;
  const choices: [string, string, string][] = [];
  if (draft && transfer) {
    const ads = (v: boolean) => (v ? '开启' : '关闭');
    choices.push(
      ['dnsAds', 'DNS 广告拒绝', ads(draft.dnsAds)],
      ['trafficAds', '流量广告阻断', ads(draft.trafficAds)],
      [
        'quic',
        'QUIC 限制',
        draft.quic === 'off'
          ? '关闭'
          : draft.quic === 'foreign'
            ? '境外 UDP 443'
            : transfer.services
                .filter((s) => draft.limited.includes(s.id))
                .map((s) => s.name)
                .join('、'),
      ],
      ['lists', '替换托管名单', count ? count + ' 条精确域名' : '清空托管名单'],
    );
    const groups = Object.keys(draft.groups).filter((k) => draft.groups[k].trim());
    if (groups.length) choices.push(['groups', '新增分组', groups.join('、')]);
    for (const s of transfer.services)
      if (draft.targets[s.id]) choices.push(['service:' + s.id, s.name, labels[draft.targets[s.id]]]);
  }
  if (custom)
    choices.push(
      ['customRules', '自定义规则', '仅更新托管规则区'],
      ['customGroups', '自定义分组', '更新托管分组和成员'],
    );
  async function run(action: 'preview' | 'publish' | 'rollback', snap?: SnapshotMeta) {
    setBusy(action);
    setError('');
    const targets = Object.fromEntries(
      Object.entries(draft?.targets ?? {}).filter(([id]) => selected.includes('service:' + id)),
    );
    const sections = selected.filter((k) => !k.startsWith('service:'));
    if (Object.keys(targets).length) sections.push('services');
    try {
      const body =
        action === 'rollback'
          ? snap
            ? { target_id: snap.id, revision: snap.rollback_token }
            : { revision: status?.rollback }
          : { draft: { ...draft, targets }, sections, revision: preview?.revision };
      const res = await apiFetch<Review>(path + action, { method: 'POST', body: JSON.stringify(body) });
      if (action === 'preview') {
        setPreview(res);
        setStatus({ ...res, message: '' });
      } else {
        setStatus(res);
        setSelected([]);
        setPreview(undefined);
        window.scrollTo(0, 0);
      }
    } catch (e) {
      setError((e as Error).message);
      setPreview(undefined);
      if (action !== 'preview') setStatus(await apiFetch<Review>(path + 'status').catch(() => undefined));
    } finally {
      setBusy('');
    }
  }
  return (
    <div className="rule-center space-y-4">
      <button
        className="inline-flex items-center min-h-11 text-[var(--accent)]"
        onClick={onBack}
        disabled={!!busy}
      >
        <ChevronLeft size={18} />
        返回规则中心
      </button>
      <header className="flex flex-wrap justify-between items-center gap-3">
        <h1>规则变更</h1>
      </header>
      <section className="card p-4 space-y-2" role="status">
        {!admin ? (
          '解锁管理模式后可审查和发布规则。'
        ) : !status ? (
          error ? (
            '状态不可用'
          ) : (
            '正在读取配置…'
          )
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong>{status.enabled ? '当前配置 · ' + status.base : '仅限草稿'}</strong>
              {status.rollback && (
                <button
                  className="rc-btn pill-surface min-h-11"
                  disabled={!!busy}
                  onClick={() => {
                    if (confirm('将恢复到上次规则发布前的完整配置，并重新加载服务。确认回滚？'))
                      run('rollback');
                  }}
                >
                  <RotateCcw size={15} />
                  回滚上次变更
                </button>
              )}
            </div>
            {status.message && <p>{status.message}</p>}
            {status.history && status.history.length > 0 && (
              <details className="pt-2 border-t border-[var(--border)]">
                <summary className="text-xs muted-text">历史快照（最近 {status.history.length} 版）</summary>
                <div className="divide-y divide-[var(--border)] mt-2">
                  {status.history.map((h) => (
                    <div
                      key={h.id}
                      className="flex flex-wrap items-center justify-between gap-2 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-mono">
                          {h.base} → {h.published}
                        </div>
                        <div className="muted-text">
                          {h.at}
                          {h.summary
                            ? ' · ' +
                              h.summary
                                .replace('customGroups', '自定义分组')
                                .replace('customRules', '自定义规则')
                            : ''}
                        </div>
                      </div>
                      {h.rollback_token && (
                        <button
                          className="rc-btn pill-surface min-h-11"
                          disabled={!!busy}
                          onClick={() => {
                            if (confirm(`确认恢复到快照 ${h.base}（${h.at}）并重载服务？`)) {
                              run('rollback', h);
                            }
                          }}
                        >
                          恢复此版
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </details>
            )}
          </>
        )}
      </section>
      {admin &&
        status?.enabled &&
        (!draft && !custom ? (
          <p className="card p-4">在规则中心选择「自定义」或编辑分流草稿后，可审查并发布变更。</p>
        ) : (
          <>
            <section className="card p-4">
              <h2>选择要合并的内容</h2>
              <p className="muted-text text-sm mt-1 mb-3">
                {custom
                  ? '只发布已保存的草稿。仅选规则时不会更换任何分组成员。新增分组及其首条规则请一起勾选。'
                  : '只修改勾选项。白名单使用现有 DNS 默认上游和 proxy 出口。'}
              </p>
              <fieldset disabled={!!busy} className="divide-y divide-[var(--border)]">
                {choices.map(([key, name, value]) => (
                  <label key={key} className="flex items-center min-h-12 gap-3 cursor-pointer py-2">
                    <input
                      type="checkbox"
                      className="size-5 shrink-0 accent-[var(--accent)]"
                      checked={selected.includes(key)}
                      onChange={(e) => {
                        setSelected(
                          e.target.checked ? [...selected, key] : selected.filter((k) => k !== key),
                        );
                        setPreview(undefined);
                        setError('');
                      }}
                    />
                    <span className="font-medium">{name}</span>
                    <span className="ml-auto muted-text text-right max-w-[50%]">{value}</span>
                  </label>
                ))}
              </fieldset>
              {!preview && (
                <button
                  className="rc-btn rc-save mt-3 min-h-11 w-full sm:w-auto"
                  disabled={!!busy || !selected.length}
                  onClick={() => run('preview')}
                >
                  预览差异并校验
                </button>
              )}
            </section>
            {preview && (
              <section ref={result} tabIndex={-1} className="card p-4 space-y-3 scroll-mb-24 scroll-mt-20">
                <h2>
                  <ShieldCheck />
                  dae validate 已通过
                </h2>
                <p className="muted-text">
                  {!custom && '原配置行号 · '}＋ 新增，− 删除。发布时将重新核对版本并重载服务。
                </p>
                <pre>
                  {preview.diff?.map((line, i) => (
                    <span
                      key={i}
                      className={
                        'block ' +
                        (line.startsWith('+')
                          ? 'text-emerald-800 dark:text-emerald-300'
                          : 'text-rose-800 dark:text-rose-300')
                      }
                    >
                      {line}
                    </span>
                  ))}
                </pre>
                <button
                  className="rc-btn rc-save min-h-11 w-full sm:w-auto"
                  disabled={!!busy}
                  onClick={() => run('publish')}
                >
                  发布所选变更
                </button>
              </section>
            )}
          </>
        ))}
      {busy && (
        <p role="status">
          正在{busy === 'preview' ? '校验配置' : busy === 'publish' ? '发布并自检' : '回滚并自检'}…
        </p>
      )}
      {error && (
        <section
          ref={result}
          tabIndex={-1}
          className="card p-4 text-rose-700 dark:text-rose-300 scroll-mb-24 scroll-mt-20"
          role="alert"
        >
          {error}
        </section>
      )}
    </div>
  );
}
