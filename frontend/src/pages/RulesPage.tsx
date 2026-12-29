import { RulesAndGroupsTab } from '../components/studio/RulesAndGroupsTab';
import { useEffect, useState } from 'react';
import { ArrowRight, Download, RefreshCw, ShieldCheck, Network, Route, Save } from 'lucide-react';
import { apiFetch, formatTime } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { DnsLogRecord, GroupSummary } from '../types/api';
import {
  inspect,
  relatedRules,
  checkDomain,
  parseDraftJSON,
  planText,
  labels,
  extras,
  type Draft,
  type Catalog,
  type Plan,
  type Snapshot,
} from './routing';

const storage = 'daepulse.routing.v1';
const tabs = ['生效规则', '服务分流', '广告拦截', '检查与导出', '自定义'];
const modes = { off: '不限制', foreign: '境外 UDP 443', selected: '指定服务' };
const keys = ['traffic', 'request', 'response'] as const;
type Log = { connected: boolean; records: DnsLogRecord[] };
type Geo = {
  config: { source: string; last_updated?: string };
  files: { name: string; exists: boolean; mod_time?: string }[];
};

export default function RulesPage({
  groups,
  onReview,
  admin,
  entry,
  onCustomReview,
  onHistory,
  onReturn,
}: {
  groups: GroupSummary[];
  admin: boolean;
  entry?: { group?: string; create?: boolean };
  onCustomReview: () => void;
  onHistory: () => void;
  onReturn: () => void;
  onReview?: (draft: Draft, services: Catalog['services']) => void;
}) {
  const [tab, setTab] = useState(entry ? 4 : 0);
  const [intent, setIntent] = useState<{ kind: 'rule' | 'group'; id: number } | undefined>(
    entry?.create ? { kind: 'group', id: 1 } : entry?.group ? { kind: 'rule', id: 1 } : undefined,
  );
  const [feedback, setFeedback] = useState('');
  function start(kind: 'rule' | 'group') {
    setTab(4);
    setIntent({ kind, id: Date.now() });
  }
  const [scope, setScope] = useState<(typeof keys)[number]>('traffic');
  const [query, setQuery] = useState('');
  const [test, setTest] = useState('');
  const [svcFilter, setSvcFilter] = useState('');
  const [onlyModified, setOnlyModified] = useState(false);
  const [epoch, reload] = useState(0);
  const [catalog, setCatalog] = useState<Catalog>();
  const [draft, setDraft] = useState<Draft>();
  const [plan, setPlan] = useState<Plan>();
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [dirty, setDirty] = useState(false);
  const [live, setLive] = useState<ReturnType<typeof inspect>>();
  const [log, setLog] = useState<Log>();
  const [geo, setGeo] = useState<Geo>();
  useEffect(() => {
    const c = new AbortController();
    const read = (path: string) => apiFetch<Snapshot>(path, { signal: c.signal });
    setLive(undefined);
    Promise.all([read('/api/rules'), read('/api/dns/rules')])
      .then(([a, b]) => {
        if (!c.signal.aborted) setLive(inspect(a, b));
      })
      .catch(() => {
        if (!c.signal.aborted) setLive(null);
      });
    return () => c.abort();
  }, [epoch]);
  useEffect(() => {
    if (catalog) return;
    const c = new AbortController();
    apiFetch<Catalog>('/api/rules/catalog', { signal: c.signal })
      .then((data) => {
        if (c.signal.aborted) return;
        setCatalog(data);
        let initial = data.defaults;
        const raw = localStorage.getItem(storage);
        if (raw) {
          const parsed = parseDraftJSON(raw);
          if (parsed) {
            initial = parsed;
          } else {
            setMessage('无法读取本地草稿，已使用新机默认值');
          }
        }
        setDraft(initial);
      })
      .catch(() => {
        if (!c.signal.aborted) setMessage('模板读取失败，请刷新');
      });
    return () => c.abort();
  }, [epoch, catalog]);
  useEffect(() => {
    if (tab !== 2) return;
    const c = new AbortController();
    setLog(undefined);
    setGeo(undefined);
    apiFetch<Log>('/api/dns/log?limit=200', { signal: c.signal })
      .then(setLog)
      .catch(() => {});
    apiFetch<Geo>('/api/studio/geodata', { signal: c.signal })
      .then(setGeo)
      .catch(() => {});
    return () => c.abort();
  }, [tab, epoch]);
  useEffect(() => {
    if (!draft || tab === 0 || tab === 4) return;
    setError('');
    setPlan(undefined);
    const c = new AbortController();
    const id = setTimeout(() => {
      apiFetch<Plan>('/api/rules/preview', { method: 'POST', body: JSON.stringify(draft), signal: c.signal })
        .then((p) => {
          if (!c.signal.aborted) setPlan(p);
        })
        .catch((e) => {
          if (!c.signal.aborted) setError(e.message);
        });
    }, 240);
    return () => {
      c.abort();
      clearTimeout(id);
    };
  }, [draft, epoch, tab === 0 || tab === 4]);
  function locate(layer: 'request' | 'traffic') {
    setTab(0);
    setScope(layer);
    setQuery('category-ads-all');
    requestAnimationFrame(() =>
      document.getElementById('runtime-rules')?.scrollIntoView({ block: 'center' }),
    );
  }
  function change(patch: Partial<Draft>) {
    if (!draft) return;
    setPlan(undefined);
    setError('');
    setMessage('');
    setDirty(true);
    setDraft({ ...draft, ...patch });
  }
  function save() {
    if (!draft || !plan || error) return;
    try {
      localStorage.setItem(storage, JSON.stringify(draft));
      setDirty(false);
      setMessage('已保存到当前浏览器，未提交到发布队列');
      return true;
    } catch {
      setMessage('浏览器无法保存，请导出片段');
    }
  }
  function download() {
    if (!plan) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([planText(plan)], { type: 'text/plain' }));
    a.download = 'daepulse-routing.txt';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  const rows =
    live?.[scope].filter((r) => r.expression.toLowerCase().includes(query.trim().toLowerCase())) ?? [];
  const rejected = log?.records?.filter((r) => /^(reject(ed)?|block(ed)?|refused)$/i.test(r.status)) ?? [];
  const site = geo?.files?.find((f) => f.name === 'geosite.dat' && f.exists);
  const unknown = live === undefined ? '读取中' : '无法确认';
  const before = catalog ? planText(catalog.baseline).split('\n') : [];
  const after = plan ? planText(plan).split('\n') : [];
  const diff = [
    ...before.filter((x) => !after.includes(x)).map((x) => '− ' + x),
    ...after.filter((x) => !before.includes(x)).map((x) => '+ ' + x),
  ];
  const actions = Object.keys(labels).filter((k) => !extras.includes(k) || draft?.groups[k]?.trim());
  const referenced = (text: string) => [
    ...new Set([...text.matchAll(/geosite:\s*([\w@!-]+)/gi)].map((m) => m[1])),
  ];
  const observed = live
    ? referenced([...live.traffic, ...live.request, ...live.response].map((r) => r.expression).join(' '))
    : [];
  const unverified = referenced(after.join(' ')).filter((tag) => !observed.includes(tag));
  const modifiedCount =
    draft && catalog
      ? catalog.services.filter((r) => (draft.targets[r.id] || r.target) !== r.target).length
      : 0;
  const serviceGroups = (() => {
    if (!catalog || !draft) return [];
    const aiIDs = new Set([
      'gemini',
      'openai',
      'claude',
      'cursor',
      'cn_ai',
      'google_account',
      'google_other',
    ]);
    const streamIDs = new Set(['youtube', 'netflix', 'disney', 'spotify', 'bahamut']);
    const q = svcFilter.trim().toLowerCase();
    const visible = catalog.services.filter((r) => {
      const cur = draft.targets[r.id] || r.target;
      if (onlyModified && cur === r.target) return false;
      if (q && !r.name.toLowerCase().includes(q) && !r.match.toLowerCase().includes(q)) return false;
      return true;
    });
    const ai = visible.filter((r) => aiIDs.has(r.id) || r.target === 'ai_service');
    const stream = visible.filter(
      (r) => !ai.includes(r) && (streamIDs.has(r.id) || r.target === 'streaming'),
    );
    const other = visible.filter((r) => !ai.includes(r) && !stream.includes(r));
    return [
      { key: 'ai', title: 'AI 服务', items: ai },
      { key: 'stream', title: '流媒体', items: stream },
      { key: 'other', title: '开发与常用', items: other },
    ].filter((g) => g.items.length > 0);
  })();
  return (
    <div className="rule-center space-y-4">
      <header className="flex justify-between gap-3 items-center">
        <div>
          <h1>规则中心</h1>
          <p className="muted-text text-xs mt-1">
            {live ? 'DAE 运行版本 ' + live.generation + ' · 只读快照' : unknown}
          </p>
        </div>
        <button className="rc-btn pill-surface" onClick={() => reload(epoch + 1)} aria-label="刷新线上状态">
          <RefreshCw size={16} />
          <span className="hidden sm:inline">刷新</span>
        </button>
      </header>
      <div className="flex flex-wrap gap-2">
        {entry && (
          <button className="rc-btn pill-surface" onClick={onReturn}>
            返回分组
          </button>
        )}
        <button className="rc-btn rc-save" onClick={() => start('rule')}>
          新增规则
        </button>
        <button className="rc-btn pill-surface" onClick={() => start('group')}>
          新建分组
        </button>
        <button className="rc-btn pill-surface sm:ml-auto" onClick={onHistory}>
          发布记录与回滚
        </button>
      </div>
      {tab === 0 && (
        <>
          {live === null && (
            <p role="alert" className="card p-4 text-sm">
              无法取得同一版本的流量和 DNS 规则。请刷新，当前状态未知。
            </p>
          )}
          <div className="grid gap-3 grid-cols-2 xl:grid-cols-[2fr_1fr_1fr]">
            <section className="card p-4 col-span-2 xl:col-span-1">
              <div className="flex items-center justify-between gap-2">
                <h2>
                  <ShieldCheck />
                  广告防护
                </h2>
                <StatusBadge tone={!live ? 'neutral' : live.dns && live.ads ? 'good' : 'warn'}>
                  {!live
                    ? unknown
                    : live.dns && live.ads
                      ? '双层已配置'
                      : live.ads || live.dns
                        ? '单层已配置'
                        : '未识别'}
                </StatusBadge>
              </div>
              <div className="flex items-center gap-2 mt-2 text-sm flex-wrap">
                <button className="text-[var(--accent)] hover:underline" onClick={() => locate('request')}>
                  DNS {live ? (live.dns ? '拒绝 #' + live.dns.index : '未识别') : '—'}
                </button>
                <ArrowRight size={16} className="muted-text" />
                <button className="text-[var(--accent)] hover:underline" onClick={() => locate('traffic')}>
                  流量 {live ? (live.ads ? '阻断 #' + live.ads.index : '未识别') : '—'}
                </button>
              </div>
            </section>
            <section className="card p-4">
              <h2>
                <Network />
                QUIC
              </h2>
              <p className="mt-2 text-sm">{live?.quic ?? unknown}</p>
            </section>
            <section className="card p-4">
              <h2>
                <Route />
                默认出口
              </h2>
              <p className="mt-2 text-sm">
                {live?.fallback ? labels[live.fallback] || live.fallback : unknown}
              </p>
            </section>
          </div>
        </>
      )}
      <div className="segmented-track rc-tabs" role="group" aria-label="规则中心视图">
        {[0, 4, 1, 2, 3].map((i) => (
          <button
            key={i}
            className={'segmented-item ' + (tab === i ? 'segmented-item-active' : '')}
            aria-pressed={tab === i}
            onClick={() => setTab(i)}
          >
            {tabs[i]}
          </button>
        ))}
      </div>
      {tab === 4 && (
        <>
          {feedback && (
            <p role="status" className="card p-3">
              {feedback}
            </p>
          )}
          <RulesAndGroupsTab
            adminUnlocked={admin}
            liveGroups={groups.map((g) => g.name)}
            initialAction={entry?.group}
            intent={intent}
            onReview={onCustomReview}
            onNotify={(_, text) => setFeedback(text)}
          />
        </>
      )}
      {tab !== 4 && message && (
        <p role="status" className="accent-badge p-3 rounded-xl">
          {message}
        </p>
      )}
      {tab === 0 && (
        <>
          <section className="card p-4 space-y-3">
            <h2>当前出口组</h2>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              {groups.map((g) => (
                <div className="min-w-0" key={g.id}>
                  <p className="font-medium truncate">{g.name}</p>
                  <p className="muted-text text-xs truncate">
                    {g.member_count} 节点 · TCP{' '}
                    {g.selection.tcp_member_name === g.selection.tcp_member_id
                      ? '等待节点信息'
                      : g.selection.tcp_member_name || '—'}
                  </p>
                </div>
              ))}
            </div>
            {!groups.length && <p>暂未取得实时分组</p>}
          </section>
          {live && (
            <section id="runtime-rules" className="card p-4">
              <div className="flex items-center gap-3 justify-between flex-wrap mb-3">
                <div className="flex gap-1 flex-wrap">
                  {keys.map((k, i) => (
                    <button
                      className={'rc-btn ' + (scope === k ? 'accent-badge' : 'muted-text')}
                      aria-pressed={scope === k}
                      key={k}
                      onClick={() => {
                        setScope(k);
                        setQuery('');
                      }}
                    >
                      {['流量', 'DNS 请求', 'DNS 响应'][i]} {live[k].length}
                    </button>
                  ))}
                </div>
                <input
                  type="search"
                  value={query}
                  aria-label="筛选生效规则"
                  placeholder="搜索域名、出口或条件"
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>
              {!rows.length && <p className="muted-text">没有匹配的规则</p>}
              {rows.map((r) => (
                <div key={r.index} className="rc-rule">
                  <span className="muted-text">#{r.index}</span>
                  <code>{r.expression.split('->')[0]}</code>
                  <StatusBadge
                    tone={['block', 'reject'].includes(r.outbound || r.action || '') ? 'warn' : 'neutral'}
                  >
                    {r.expression.split('->')[1]?.trim() || r.action || r.outbound || '兜底'}
                  </StatusBadge>
                </div>
              ))}
            </section>
          )}
        </>
      )}
      {tab !== 0 && tab !== 4 && draft && catalog && (
        <>
          <div className="flex flex-wrap gap-2 items-center justify-between">
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <strong>分流策略编辑</strong>
                {modifiedCount > 0 && <StatusBadge tone="info">已修改 {modifiedCount} 项</StatusBadge>}
                {dirty && <StatusBadge tone="warn">未保存</StatusBadge>}
              </div>
              <p className="muted-text text-xs mt-1">
                调整常见服务的出口分组、广告拦截或 QUIC 策略；修改后点「保存并应用」预览差异并安全写入 DAE。
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              {onReview && (
                <button
                  className="rc-btn rc-save"
                  disabled={!plan || !!error}
                  onClick={() => {
                    if (save()) onReview(draft, catalog.services);
                  }}
                >
                  保存并应用 <ArrowRight size={15} />
                </button>
              )}
              <button
                className="rc-btn pill-surface"
                onClick={() => {
                  if (confirm('将编辑区恢复为默认策略？保存后才会覆盖本地缓存。')) change(catalog.defaults);
                }}
              >
                恢复默认
              </button>
              <button className="rc-btn pill-surface" disabled={!plan || !!error} onClick={save}>
                <Save size={15} />
                暂存
              </button>
            </div>
          </div>
          {error && (
            <p role="alert" className="text-rose-700 dark:text-rose-300">
              {error}
            </p>
          )}
          {tab === 1 && (
            <div className="space-y-3">
              <section className="card p-3.5 flex flex-wrap items-center gap-2.5 justify-between">
                <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[200px]">
                  <input
                    type="search"
                    value={svcFilter}
                    aria-label="筛选服务"
                    placeholder="筛选服务或域名…"
                    onChange={(e) => setSvcFilter(e.target.value)}
                  />
                  <button
                    type="button"
                    aria-pressed={onlyModified}
                    onClick={() => setOnlyModified((v) => !v)}
                    className={
                      'rc-btn shrink-0 ' + (onlyModified ? 'accent-badge' : 'pill-surface muted-text')
                    }
                  >
                    仅看已修改{modifiedCount > 0 ? ` (${modifiedCount})` : ''}
                  </button>
                </div>
                <label className="flex items-center gap-2 text-xs shrink-0">
                  <span className="muted-text whitespace-nowrap">QUIC 限制</span>
                  <select
                    className="!w-auto min-w-[8.5rem]"
                    value={draft.quic}
                    onChange={(e) => change({ quic: e.target.value })}
                  >
                    {Object.entries(modes).map(([k, n]) => (
                      <option key={k} value={k}>
                        {n}
                      </option>
                    ))}
                  </select>
                </label>
                {draft.quic === 'selected' && (
                  <div className="w-full pt-2 border-t border-[var(--border)] grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-x-3">
                    {catalog.services.map((r) => (
                      <label className="rc-check text-xs" key={r.id}>
                        <input
                          type="checkbox"
                          checked={draft.limited.includes(r.id)}
                          onChange={(e) =>
                            change({
                              limited: e.target.checked
                                ? [...draft.limited, r.id]
                                : draft.limited.filter((id) => id !== r.id),
                            })
                          }
                        />
                        {r.name}
                      </label>
                    ))}
                  </div>
                )}
              </section>

              {serviceGroups.length === 0 ? (
                <p className="card p-4 muted-text text-sm">没有匹配的服务项</p>
              ) : (
                serviceGroups.map((group) => (
                  <section key={group.key} className="card p-4 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <h2>{group.title}</h2>
                      <span className="text-xs muted-text">{group.items.length} 项</span>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                      {group.items.map((r) => {
                        const cur = draft.targets[r.id] || r.target;
                        const changed = cur !== r.target;
                        return (
                          <div
                            key={r.id}
                            className={`rounded-xl border px-3 py-2.5 space-y-1.5 ${
                              changed
                                ? 'border-[var(--accent)]/60 bg-[var(--accent)]/5'
                                : 'border-[var(--border)] bg-[var(--surface-muted)]/40'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="font-medium truncate">{r.name}</span>
                                {changed && <StatusBadge tone="info">已改</StatusBadge>}
                              </div>
                              <select
                                className="!w-auto min-w-[7.5rem] !py-1.5 text-xs shrink-0"
                                aria-label={r.name + '出口'}
                                value={cur}
                                onChange={(e) =>
                                  change({ targets: { ...draft.targets, [r.id]: e.target.value } })
                                }
                              >
                                {[...new Set([...actions, cur])].map((a) => (
                                  <option key={a} value={a}>
                                    {labels[a]}
                                    {!actions.includes(a) ? '（缺少节点）' : ''}
                                  </option>
                                ))}
                              </select>
                            </div>
                            <details>
                              <summary className="text-xs muted-text">规则详情</summary>
                              <div className="mt-1.5 space-y-1 text-xs">
                                <code className="block muted-text">{r.match}</code>
                                <p className="muted-text">
                                  线上参考 ·{' '}
                                  {live ? relatedRules(r, live.traffic) || '无显式对应项' : unknown}
                                </p>
                              </div>
                            </details>
                          </div>
                        );
                      })}
                    </div>
                  </section>
                ))
              )}

              <details className="card p-4">
                <summary className="font-semibold text-sm">高级：新增自定义出口组（留空不生成）</summary>
                <p className="muted-text text-xs mt-2 mb-3">
                  输入配置中的节点别名，以逗号分隔。留空不生成该组，发布前请核对别名。
                </p>
                <div className="space-y-2">
                  {extras.map((k) => (
                    <label key={k} className="rc-route">
                      {labels[k]}
                      <input
                        value={draft.groups[k] || ''}
                        placeholder="例如 SG_01, JP_02"
                        onChange={(e) => change({ groups: { ...draft.groups, [k]: e.target.value } })}
                      />
                    </label>
                  ))}
                </div>
              </details>
            </div>
          )}
          {tab === 2 && (
            <>
              <section className="card p-4 space-y-2">
                <h2>广告规则 · category-ads-all</h2>
                <p className="muted-text">
                  面板配置的 GeoSite 来源 · {geo?.config?.source || '来源未知'} ·{' '}
                  {site?.mod_time ? '文件时间 ' + formatTime(site.mod_time, true) : '未取得目标文件时间'}
                </p>
                <label className="rc-check">
                  <input
                    type="checkbox"
                    checked={draft.dnsAds}
                    onChange={(e) => change({ dnsAds: e.target.checked })}
                  />
                  DNS 请求拒绝
                </label>
                <label className="rc-check">
                  <input
                    type="checkbox"
                    checked={draft.trafficAds}
                    onChange={(e) => change({ trafficAds: e.target.checked })}
                  />
                  流量路由阻断
                </label>
                <p className="muted-text">
                  下列精确域名独立于上方开关，位于私网保护之后、广告与 QUIC 规则之前。白名单使用 googledns 和
                  proxy，黑名单与恶意域名均双层阻断。
                </p>
                <div className="grid gap-3 lg:grid-cols-3">
                  {(['allow', 'deny', 'malware'] as const).map((k, i) => (
                    <label key={k}>
                      {['白名单', '黑名单', '恶意域名'][i]}
                      <textarea
                        className="mt-2"
                        rows={4}
                        placeholder="每行一个完整域名"
                        value={draft[k]}
                        onChange={(e) => change({ [k]: e.target.value })}
                      />
                    </label>
                  ))}
                </div>
              </section>
              <section className="card p-4 space-y-2">
                <h2>线上 DNS 拒绝记录</h2>
                <p className="muted-text">
                  {log?.connected
                    ? '最近 ' +
                      (log.records?.length || 0) +
                      ' 条样本中有 ' +
                      rejected.length +
                      ' 条明确拒绝或阻断。不能据此推断广告命中率。'
                    : '未取得 DNS 日志'}
                </p>
                {rejected.map((r, i) => (
                  <p className="break-all" key={r.id || i}>
                    {formatTime(r.observed_at)} · {r.domain} · {r.status}
                  </p>
                ))}
              </section>
            </>
          )}
          {tab === 3 && (
            <>
              <section className="card p-4 space-y-3">
                <h2>线上规则检查</h2>
                {!live ? (
                  <p>{unknown}</p>
                ) : live.issues.length ? (
                  live.issues.map((x, i) => (
                    <p className="break-all" key={i}>
                      {x}
                    </p>
                  ))
                ) : (
                  <p>未发现重复条件或明显的广告前置例外。</p>
                )}
                <p className="muted-text">仅检查相同条件和部分前置例外，不展开 GeoSite 集合。</p>
              </section>
              <section className="card p-4 space-y-3">
                <h2>草稿域名测试</h2>
                <input
                  aria-label="草稿域名测试"
                  value={test}
                  placeholder="例如 chatgpt.com"
                  onChange={(e) => setTest(e.target.value)}
                />
                <p>{checkDomain(test, draft, catalog.services)}</p>
                <p className="muted-text">仅匹配精确名单和显式后缀，不发出 DNS 请求或连接。</p>
              </section>
              {plan && (
                <section className="card p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h2>相对新机默认模板的变化</h2>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          const blob = new Blob([JSON.stringify(draft, null, 2)], {
                            type: 'application/json',
                          });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement('a');
                          a.href = url;
                          a.download = 'daepulse-routing-draft.json';
                          a.click();
                          URL.revokeObjectURL(url);
                        }}
                        className="rc-btn pill-surface"
                      >
                        导出草稿 JSON
                      </button>
                      <label className="rc-btn pill-surface cursor-pointer">
                        导入草稿 JSON
                        <input
                          type="file"
                          accept=".json,application/json"
                          className="sr-only"
                          onChange={(e) => {
                            const file = e.target.files?.[0];
                            e.target.value = '';
                            if (!file) return;
                            file.text().then((txt) => {
                              const parsed = parseDraftJSON(txt);
                              if (!parsed) {
                                setMessage('草稿 JSON 格式无效，未导入');
                                return;
                              }
                              setDraft(parsed);
                              setDirty(true);
                              setMessage('已导入草稿，请检查差异后保存');
                            });
                          }}
                        />
                      </label>
                      <button onClick={download} className="rc-btn pill-surface">
                        <Download size={16} />
                        导出片段
                      </button>
                    </div>
                  </div>
                  {unverified.length > 0 && (
                    <p className="muted-text">
                      以下标签未在当前快照中确认，请核对目标规则库：{unverified.join('、')}
                    </p>
                  )}
                  <pre>{diff.join('\n') || '与新机默认模板相同'}</pre>
                  <details>
                    <summary>查看完整分流片段</summary>
                    <pre>{planText(plan)}</pre>
                  </details>
                  <p className="muted-text">
                    仅校验输入与引用关系。目标设备需另行确认 GeoSite
                    标签、节点别名与上游，片段不能直接替换整份配置。
                  </p>
                </section>
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}
