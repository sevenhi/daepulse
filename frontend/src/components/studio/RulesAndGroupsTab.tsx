import { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, Edit2, Layers, Plus, Route, Save, Search, Trash2 } from 'lucide-react';
import { apiFetch } from '../../api/client';
import { StatusBadge } from '../StatusBadge';
import type {
  StudioCustomGroup,
  StudioCustomRule,
  StudioRuleMatchType,
  StudioRulesResponse,
} from '../../types/api';

const MATCH_TYPE_META: Record<StudioRuleMatchType, { label: string; placeholder: string }> = {
  domain_suffix: { label: '域名后缀', placeholder: '例如：cursor.sh, x.ai' },
  domain_full: { label: '完整域名', placeholder: '例如：api.example.com' },
  domain_keyword: { label: '域名关键词', placeholder: '例如：openai, gemini' },
  geosite: { label: 'GeoSite 集合', placeholder: '例如：openai, category-games@cn' },
  dip: { label: '目标 IP / CIDR', placeholder: '例如：203.0.113.0/24' },
  sip: { label: '局域网源 IP', placeholder: '例如：192.0.2.10/32' },
  dport: { label: '目标端口', placeholder: '例如：443, 8000-8080' },
  raw: { label: '高级原生表达式', placeholder: '例如：l4proto(udp) && dport(50000-60000) -> direct' },
};

const BUILTIN_ACTIONS = [
  { value: 'direct', label: 'direct（直连）' },
  { value: 'must_direct', label: 'must_direct（强制直连）' },
  { value: 'block', label: 'block（拦截）' },
  { value: 'proxy', label: 'proxy（日常代理）' },
  { value: 'ai_service', label: 'ai_service（AI 优选）' },
  { value: 'streaming', label: 'streaming（流媒体）' },
  { value: 'download', label: 'download（下载带宽）' },
];

const POLICY_OPTIONS: { value: StudioCustomGroup['policy']; label: string }[] = [
  { value: 'min_moving_avg', label: 'min_moving_avg（低延迟移动均值，推荐）' },
  { value: 'min', label: 'min（最低瞬时延迟）' },
  { value: 'min_avg10', label: 'min_avg10（最近10次均值）' },
  { value: 'fixed(0)', label: 'fixed(0)（固定首节点）' },
  { value: 'random', label: 'random（随机）' },
];

function emptyGroup(): StudioCustomGroup {
  return {
    id: '',
    name: '',
    policy: 'min_moving_avg',
    mode: 'manual',
    manual_nodes: [],
    include_countries: [],
    exclude_countries: ['HK', 'CN', 'RU'],
    require_ai: false,
    require_stream: false,
    max_nodes: 5,
    min_nodes: 1,
    pinned_nodes: [],
  };
}

export function RulesAndGroupsTab({
  adminUnlocked,
  initialAction,
  intent,
  onReview,
  liveGroups,
  onNotify,
}: {
  adminUnlocked: boolean;
  liveGroups: string[];
  initialAction?: string;
  intent?: { kind: 'rule' | 'group'; id: number };
  onReview: () => void;

  onNotify: (tone: 'good' | 'bad', text: string) => void;
}) {
  const [rules, setRules] = useState<StudioCustomRule[]>([]);
  const [groups, setGroups] = useState<StudioCustomGroup[]>([]);
  const [availableNodes, setAvailableNodes] = useState<string[]>([]);
  const [dirty, setDirty] = useState(false);
  const [failure, setFailure] = useState(false);
  const [loading, setLoading] = useState(true);
  const [savingRules, setSavingRules] = useState(false);
  const [savingGroups, setSavingGroups] = useState(false);

  // Add-rule draft
  const [editRule, setEditRule] = useState<number | null>(null);
  const [newMatchType, setNewMatchType] = useState<StudioRuleMatchType>('domain_suffix');
  const [newValue, setNewValue] = useState('');
  const [newAction, setNewAction] = useState(initialAction || 'ai_service');
  const [newComment, setNewComment] = useState('');

  // Add/Edit-group draft
  const [showGroupForm, setShowGroupForm] = useState(false);
  const [editingGroupIdx, setEditingGroupIdx] = useState<number | null>(null);
  const [grpDraft, setGrpDraft] = useState<StudioCustomGroup>(emptyGroup());
  const [incText, setIncText] = useState('');
  const [excText, setExcText] = useState('HK, CN, RU');
  const [pinText, setPinText] = useState('');
  const [nodeSearch, setNodeSearch] = useState('');

  const load = useCallback(async () => {
    try {
      const data = await apiFetch<StudioRulesResponse>('/api/studio/rules');
      setRules(data.custom_rules || []);
      setGroups(data.custom_groups || []);
      setAvailableNodes(data.available_nodes || []);
    } catch {
      setFailure(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const actionOptions = useMemo(() => {
    const custom = groups.map((g) => ({ value: g.name, label: `${g.name}（自定义分组）` }));
    const known = [...BUILTIN_ACTIONS, ...custom];
    const extra = new Set([...liveGroups, ...(initialAction ? [initialAction] : [])]);
    return [
      ...known,
      ...Array.from(extra)
        .filter((n) => !known.some((a) => a.value === n))
        .map((value) => ({ value, label: value })),
    ];
  }, [groups, initialAction, liveGroups]);

  const persistRules = async (nextRules: StudioCustomRule[]) => {
    if (!adminUnlocked) {
      onNotify('bad', '请先解锁管理模式');
      return;
    }
    setSavingRules(true);
    try {
      const res = await apiFetch<{ custom_rules: StudioCustomRule[] }>('/api/studio/rules', {
        method: 'PUT',
        body: JSON.stringify({ custom_rules: nextRules }),
      });
      setRules(res.custom_rules || []);
      setDirty(false);
      onNotify('good', '规则草稿已保存，尚未发布');
      return true;
    } catch (err) {
      onNotify('bad', err instanceof Error ? err.message : '保存规则失败');
    } finally {
      setSavingRules(false);
    }
  };

  const persistGroups = async (nextGroups: StudioCustomGroup[]) => {
    if (!adminUnlocked) {
      onNotify('bad', '请先解锁管理模式');
      return;
    }
    setSavingGroups(true);
    try {
      const res = await apiFetch<{ custom_groups: StudioCustomGroup[] }>('/api/studio/groups', {
        method: 'PUT',
        body: JSON.stringify({ custom_groups: nextGroups }),
      });
      setGroups(res.custom_groups || []);
      onNotify('good', '分组草稿已保存，可为此分组添加规则');
      return true;
    } catch (err) {
      onNotify('bad', err instanceof Error ? err.message : '保存分组失败');
    } finally {
      setSavingGroups(false);
    }
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newValue.trim()) {
      onNotify('bad', '请填写规则匹配内容');
      return;
    }
    const next: StudioCustomRule[] = [
      ...rules,
      {
        id: '',
        enabled: true,
        match_type: newMatchType,
        value: newValue.trim(),
        action: newAction,
        comment: newComment.trim() || undefined,
      },
    ];
    if (editRule !== null) {
      const item = next.pop()!;
      next[editRule] = { ...item, id: rules[editRule].id, enabled: rules[editRule].enabled };
    }
    if (!(await persistRules(next))) return;
    setEditRule(null);
    window.scrollTo(0, 0);
    setNewValue('');
    setNewComment('');
  };

  const moveRule = (idx: number, delta: number) => {
    const target = idx + delta;
    if (target < 0 || target >= rules.length) return;
    const copy = [...rules];
    const [item] = copy.splice(idx, 1);
    copy.splice(target, 0, item);
    setRules(copy);
    setDirty(true);
  };

  const openNewGroup = () => {
    setEditingGroupIdx(null);
    const g = emptyGroup();
    setGrpDraft(g);
    setIncText('');
    setExcText((g.exclude_countries || []).join(', '));
    setPinText('');
    setNodeSearch('');
    setShowGroupForm(true);
  };

  const openEditGroup = (idx: number) => {
    const g = groups[idx];
    setEditingGroupIdx(idx);
    setGrpDraft({
      ...g,
      manual_nodes: [...(g.manual_nodes || [])],
      include_countries: [...(g.include_countries || [])],
      exclude_countries: [...(g.exclude_countries || [])],
      pinned_nodes: [...(g.pinned_nodes || [])],
    });
    setIncText((g.include_countries || []).join(', '));
    setExcText((g.exclude_countries || []).join(', '));
    setPinText((g.pinned_nodes || []).join(', '));
    setNodeSearch('');
    setShowGroupForm(true);
  };

  const toggleManualNode = (name: string) => {
    setGrpDraft((prev) => {
      const cur = prev.manual_nodes || [];
      const next = cur.includes(name) ? cur.filter((x) => x !== name) : [...cur, name];
      return { ...prev, manual_nodes: next };
    });
  };

  const handleStageGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned: StudioCustomGroup = {
      ...grpDraft,
      name: grpDraft.name.trim(),
      include_countries: incText
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean),
      exclude_countries: excText
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean),
      pinned_nodes: pinText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    };
    const next = [...groups];
    if (editingGroupIdx !== null) {
      next[editingGroupIdx] = cleaned;
    } else {
      next.push(cleaned);
    }
    if (!(await persistGroups(next))) return;
    setNewAction(cleaned.name);
    setShowGroupForm(false);
    setEditingGroupIdx(null);
    window.scrollTo(0, 0);
  };

  const filteredNodes = useMemo(() => {
    const q = nodeSearch.trim().toLowerCase();
    if (!q) return availableNodes.slice(0, 80);
    return availableNodes.filter((n) => n.toLowerCase().includes(q)).slice(0, 80);
  }, [availableNodes, nodeSearch]);

  useEffect(() => {
    if (!intent || loading || !adminUnlocked) return;
    if (intent.kind === 'group') openNewGroup();
    else setShowGroupForm(false);
    const id = requestAnimationFrame(() => {
      const field = document.getElementById(intent.kind === 'group' ? 'custom-name' : 'custom-match');
      field?.focus({ preventScroll: true });
      field?.scrollIntoView({ block: 'nearest' });
    });
    return () => cancelAnimationFrame(id);
  }, [intent, loading, adminUnlocked]);
  if (failure) return <p role="alert">读取草稿失败，请刷新后重试。</p>;
  if (loading) {
    return <div className="card p-6 text-center text-sm muted-text">正在加载自定义分组与路由规则…</div>;
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="muted-text text-sm">
          {adminUnlocked
            ? dirty || newValue || showGroupForm
              ? '请先保存或取消编辑'
              : '保存为草稿，审查并发布后生效。节点优化不会发布草稿。'
            : '请解锁管理模式后编辑和发布。'}
        </p>
        {adminUnlocked && (
          <button
            className="rc-btn rc-save"
            onClick={onReview}
            disabled={
              dirty || showGroupForm || savingRules || savingGroups || !!newValue || editRule !== null
            }
          >
            审查已保存的变更
          </button>
        )}
      </div>
      <fieldset disabled={!adminUnlocked} className="min-w-0 space-y-4 custom-editor">
        {/* Section 1: Custom Routing Rules */}
        <div className="card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold flex items-center gap-2">
                <Route className="h-4 w-4 text-[var(--accent)]" />
                <span>自定义路由规则（{rules.length} 条）</span>
              </h2>
              <p className="text-xs muted-text mt-0.5">
                按顺序匹配。已有标记区保留原位置，新增标记区优先放在广告阻断规则之后。发布前请核对实际顺序。
              </p>
            </div>
            {dirty && (
              <button
                type="button"
                disabled={savingRules || !adminUnlocked || !dirty}
                onClick={() => persistRules(rules)}
                className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 hover:bg-teal-800 disabled:opacity-45 text-white px-3.5 py-1.5 text-xs font-semibold cursor-pointer"
              >
                <Save className="h-3.5 w-3.5" />
                {savingRules ? '保存中…' : '保存顺序与启用状态'}
              </button>
            )}
          </div>

          {/* Add Rule Form */}
          <form
            onSubmit={handleAddRule}
            className="grid sm:grid-cols-12 gap-2.5 pt-2 border-t border-[var(--border)] text-xs"
          >
            <select
              value={newMatchType}
              onChange={(e) => setNewMatchType(e.target.value as StudioRuleMatchType)}
              className="sm:col-span-3 rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2"
            >
              {(Object.keys(MATCH_TYPE_META) as StudioRuleMatchType[]).map((k) => (
                <option key={k} value={k}>
                  {MATCH_TYPE_META[k].label}
                </option>
              ))}
            </select>
            <input
              id="custom-match"
              aria-label="匹配内容"
              value={newValue}
              onChange={(e) => setNewValue(e.target.value)}
              placeholder={MATCH_TYPE_META[newMatchType].placeholder}
              className={`${newMatchType === 'raw' ? 'sm:col-span-5' : 'sm:col-span-4'} rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 font-mono`}
            />
            {newMatchType !== 'raw' && (
              <select
                aria-label="规则出口"
                value={newAction}
                onChange={(e) => setNewAction(e.target.value)}
                className="sm:col-span-2 rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-2"
              >
                {actionOptions.map((a) => (
                  <option key={a.value} value={a.value}>
                    {a.label}
                  </option>
                ))}
              </select>
            )}
            <input
              value={newComment}
              onChange={(e) => setNewComment(e.target.value)}
              placeholder="备注（可选）"
              className={`${newMatchType === 'raw' ? 'sm:col-span-2' : 'sm:col-span-2'} rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2`}
            />
            <button
              type="submit"
              disabled={savingRules}
              className="sm:col-span-1 inline-flex items-center justify-center gap-1 rounded-xl pill-surface hover:border-[var(--accent)] px-2 py-2 font-semibold cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              保存
            </button>
          </form>
          {(editRule !== null || newValue) && (
            <button
              className="rc-btn pill-surface"
              onClick={() => {
                setNewValue('');
                setNewComment('');
                setEditRule(null);
              }}
            >
              取消编辑
            </button>
          )}

          {/* Rule List */}
          {rules.length === 0 ? null : (
            <div className="space-y-2">
              {rules.map((r, idx) => (
                <div
                  key={r.id || `${idx}-${r.value}`}
                  className={`rounded-xl border px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs ${
                    r.enabled
                      ? 'border-[var(--border)] bg-[var(--surface-muted)]'
                      : 'border-[var(--border)]/60 opacity-60'
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <input
                      type="checkbox"
                      checked={r.enabled}
                      onChange={() => {
                        const copy = [...rules];
                        copy[idx] = { ...r, enabled: !r.enabled };
                        setRules(copy);
                        setDirty(true);
                      }}
                      className="cursor-pointer"
                    />
                    <StatusBadge tone="neutral">
                      {MATCH_TYPE_META[r.match_type]?.label || r.match_type}
                    </StatusBadge>
                    <span className="font-mono break-all">{r.value}</span>
                    {r.match_type !== 'raw' && (
                      <>
                        <span className="muted-text">→</span>
                        <StatusBadge
                          tone={
                            r.action === 'block' ? 'bad' : r.action.includes('direct') ? 'good' : 'accent'
                          }
                        >
                          {r.action}
                        </StatusBadge>
                      </>
                    )}
                    {r.comment && <span className="muted-text">（{r.comment}）</span>}
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      title="编辑规则"
                      disabled={editRule !== null}
                      onClick={() => {
                        setEditRule(idx);
                        setNewAction(r.action);
                        setNewMatchType(r.match_type);
                        setNewValue(r.value);
                        setNewComment(r.comment || '');
                        document.getElementById('custom-match')?.focus();
                      }}
                    >
                      <Edit2 size={15} />
                    </button>
                    <button
                      type="button"
                      disabled={editRule !== null || idx === 0}
                      onClick={() => moveRule(idx, -1)}
                      className="p-1 rounded-lg hover:bg-[var(--surface)] disabled:opacity-30 cursor-pointer"
                      title="上移"
                    >
                      <ArrowUp className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      disabled={editRule !== null || idx === rules.length - 1}
                      onClick={() => moveRule(idx, 1)}
                      className="p-1 rounded-lg hover:bg-[var(--surface)] disabled:opacity-30 cursor-pointer"
                      title="下移"
                    >
                      <ArrowDown className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      disabled={editRule !== null}
                      onClick={() => {
                        setRules(rules.filter((_, i) => i !== idx));
                        setDirty(true);
                      }}
                      className="p-1 rounded-lg text-rose-500 hover:bg-rose-500/10 cursor-pointer"
                      title="删除"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Section 2: Custom Groups */}
        <div className="card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold flex items-center gap-2">
                <Layers className="h-4 w-4 text-[var(--accent)]" />
                <span>自定义分组（{groups.length} 组）</span>
              </h2>
              <p className="text-xs muted-text mt-0.5">
                在内置分组（proxy / ai_service / streaming /
                download）之外新增专属分组，支持自动按地区/能力优选或手动选节点。
              </p>
            </div>
          </div>

          {groups.length === 0 && !showGroupForm ? (
            <div className="rounded-xl border border-dashed border-[var(--border)] p-4 text-center text-xs muted-text">
              点击页首「新建分组」添加专属出口。
            </div>
          ) : (
            <div className="grid md:grid-cols-2 gap-3">
              {groups.map((g, idx) => (
                <div
                  key={g.id || g.name}
                  className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-1.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm font-mono">{g.name}</span>
                      <StatusBadge tone={g.mode === 'auto' ? 'good' : 'accent'}>
                        {g.mode === 'auto' ? '自动优选' : '手动指定'}
                      </StatusBadge>
                    </div>
                    <div className="flex flex-wrap items-center gap-1">
                      <button
                        type="button"
                        className="rc-btn pill-surface"
                        onClick={() => {
                          setNewAction(g.name);
                          document.getElementById('custom-match')?.focus();
                        }}
                      >
                        添加规则
                      </button>
                      <button
                        type="button"
                        disabled={!adminUnlocked}
                        onClick={() => openEditGroup(idx)}
                        className="p-1 rounded-lg hover:bg-[var(--surface)] disabled:opacity-40 cursor-pointer"
                        title="编辑"
                      >
                        <Edit2 className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={!adminUnlocked || savingGroups}
                        onClick={() => {
                          if (!window.confirm(`确定删除自定义分组 ${g.name} 吗？`)) return;
                          persistGroups(groups.filter((_, i) => i !== idx));
                        }}
                        className="p-1 rounded-lg text-rose-500 hover:bg-rose-500/10 disabled:opacity-40 cursor-pointer"
                        title="删除"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                  <div className="muted-text">策略：{g.policy}</div>
                  {g.mode === 'auto' ? (
                    <div className="muted-text space-y-0.5">
                      <div>
                        地区：{g.include_countries?.length ? `仅限 ${g.include_countries.join('/')}` : '不限'}
                        {g.exclude_countries?.length ? ` · 排除 ${g.exclude_countries.join('/')}` : ''}
                      </div>
                      <div>
                        数量：{g.min_nodes}–{g.max_nodes} 个{g.require_ai ? ' · 需 AI 可用' : ''}
                        {g.require_stream ? ' · 需流媒体可用' : ''}
                      </div>
                    </div>
                  ) : (
                    <div className="muted-text">
                      指定节点（{g.manual_nodes?.length || 0}）：
                      {(g.manual_nodes || []).join('、') || '未选择'}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {/* Group Add/Edit Form */}
          {showGroupForm && (
            <form
              onSubmit={handleStageGroup}
              className="rounded-xl border border-teal-500/40 bg-teal-500/5 p-4 space-y-3 text-xs"
            >
              <div className="font-semibold text-sm">
                {editingGroupIdx !== null ? '编辑自定义分组' : '新增自定义分组'}
              </div>
              <div className="grid sm:grid-cols-3 gap-3">
                <div>
                  <label className="muted-text">分组名称（英文/数字/下划线）</label>
                  <input
                    required
                    id="custom-name"
                    aria-label="分组名称"
                    value={grpDraft.name}
                    onChange={(e) => setGrpDraft({ ...grpDraft, name: e.target.value })}
                    placeholder="例如：jp_work"
                    className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2 font-mono"
                  />
                </div>
                <div>
                  <label className="muted-text">DAE 选路策略</label>
                  <select
                    value={grpDraft.policy}
                    onChange={(e) =>
                      setGrpDraft({ ...grpDraft, policy: e.target.value as StudioCustomGroup['policy'] })
                    }
                    className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2"
                  >
                    {POLICY_OPTIONS.map((p) => (
                      <option key={p.value} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="muted-text">节点来源模式</label>
                  <select
                    value={grpDraft.mode}
                    onChange={(e) => setGrpDraft({ ...grpDraft, mode: e.target.value as 'auto' | 'manual' })}
                    className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2"
                  >
                    <option value="auto">按已核实评分筛选</option>
                    <option value="manual">手动勾选固定节点</option>
                  </select>
                </div>
              </div>

              {grpDraft.mode === 'auto' ? (
                <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  <div>
                    <label className="muted-text">仅限地区代码（留空不限）</label>
                    <input
                      value={incText}
                      onChange={(e) => setIncText(e.target.value)}
                      placeholder="例如：JP, SG"
                      className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2 font-mono"
                    />
                  </div>
                  <div>
                    <label className="muted-text">排除地区代码</label>
                    <input
                      value={excText}
                      onChange={(e) => setExcText(e.target.value)}
                      placeholder="例如：HK, CN, RU"
                      className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2 font-mono"
                    />
                  </div>
                  <div>
                    <label className="muted-text">最少 / 最多节点数</label>
                    <div className="mt-1 flex items-center gap-2">
                      <input
                        type="number"
                        min={1}
                        max={30}
                        value={grpDraft.min_nodes}
                        onChange={(e) => setGrpDraft({ ...grpDraft, min_nodes: Number(e.target.value) || 1 })}
                        className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-2.5 py-2"
                      />
                      <span>–</span>
                      <input
                        type="number"
                        min={1}
                        max={30}
                        value={grpDraft.max_nodes}
                        onChange={(e) => setGrpDraft({ ...grpDraft, max_nodes: Number(e.target.value) || 5 })}
                        className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-2.5 py-2"
                      />
                    </div>
                  </div>
                  <div className="flex flex-col justify-end gap-1.5 pb-1">
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(grpDraft.require_ai)}
                        onChange={(e) => setGrpDraft({ ...grpDraft, require_ai: e.target.checked })}
                      />
                      <span>要求 AI 业务验证通过</span>
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(grpDraft.require_stream)}
                        onChange={(e) => setGrpDraft({ ...grpDraft, require_stream: e.target.checked })}
                      />
                      <span>要求流媒体可用</span>
                    </label>
                  </div>
                  <div className="sm:col-span-2 lg:col-span-4">
                    <label className="muted-text">置顶节点（可选，英文逗号分隔，自动附加优先权）</label>
                    <input
                      value={pinText}
                      onChange={(e) => setPinText(e.target.value)}
                      placeholder="例如：My_JP_Node_01"
                      className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2 font-mono"
                    />
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="muted-text">已选 {grpDraft.manual_nodes?.length || 0} 个节点</label>
                    <div className="relative">
                      <Search className="h-3.5 w-3.5 absolute left-2.5 top-2 muted-text" />
                      <input
                        value={nodeSearch}
                        onChange={(e) => setNodeSearch(e.target.value)}
                        placeholder="筛选节点名称"
                        className="pl-8 pr-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] text-xs"
                      />
                    </div>
                  </div>
                  <div className="max-h-44 overflow-y-auto rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2.5 grid sm:grid-cols-2 lg:grid-cols-3 gap-1.5">
                    {filteredNodes.length === 0 ? (
                      <div className="col-span-full text-center muted-text py-3">暂无可选节点</div>
                    ) : (
                      filteredNodes.map((nm) => {
                        const checked = Boolean(grpDraft.manual_nodes?.includes(nm));
                        return (
                          <label
                            key={nm}
                            className={`flex items-center gap-1.5 rounded-lg px-2 py-1 cursor-pointer truncate ${
                              checked
                                ? 'bg-teal-500/12 text-teal-800 dark:text-teal-200 font-medium'
                                : 'hover:bg-[var(--surface-muted)]'
                            }`}
                          >
                            <input type="checkbox" checked={checked} onChange={() => toggleManualNode(nm)} />
                            <span className="font-mono truncate">{nm}</span>
                          </label>
                        );
                      })
                    )}
                  </div>
                </div>
              )}

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setShowGroupForm(false);
                    setEditingGroupIdx(null);
                  }}
                  className="rounded-xl pill-surface px-3.5 py-1.5 font-medium cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={savingGroups}
                  className="rounded-xl bg-teal-700 hover:bg-teal-800 disabled:opacity-50 text-white px-4 py-1.5 font-semibold cursor-pointer"
                >
                  {savingGroups ? '保存中…' : '保存分组'}
                </button>
              </div>
            </form>
          )}
        </div>
      </fieldset>
    </div>
  );
}
