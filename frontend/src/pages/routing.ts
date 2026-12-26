export interface Rule {
  index: number;
  expression: string;
  outbound?: string;
  action?: string;
  kind?: string;
}
export interface Snapshot {
  connected: boolean;
  generation_id: number | string;
  rules?: Rule[];
  request?: Rule[];
  response?: Rule[];
  fallback?: { outbound: string };
}
export interface Draft {
  dnsAds: boolean;
  trafficAds: boolean;
  quic: string;
  limited: string[];
  groups: Record<string, string>;
  targets: Record<string, string>;
  allow: string;
  deny: string;
  malware: string;
}
export interface Plan {
  dns: string[];
  traffic: string[];
  groups: string[] | null;
}
export interface Service {
  id: string;
  name: string;
  match: string;
  target: string;
}
export interface Catalog {
  defaults: Draft;
  baseline: Plan;
  services: Service[];
}
export const labels: Record<string, string> = {
  proxy: '通用代理',
  ai_service: 'AI 服务',
  download: '下载加速',
  streaming: '流媒体',
  direct: '直连',
  must_direct: '强制直连',
  block: '阻断',
  gaming: '游戏专用',
  google: 'Google 专用',
  social: '社交专用',
};
export const extras = ['gaming', 'google', 'social'];
export const clean = (line: string) => line.toLowerCase().replace(/\s/g, '');
export function inspect(t?: Snapshot, d?: Snapshot) {
  if (
    !t?.connected ||
    !d?.connected ||
    t.generation_id == null ||
    t.generation_id !== d.generation_id ||
    !Array.isArray(t.rules) ||
    !Array.isArray(d.request) ||
    !Array.isArray(d.response)
  )
    return null;
  const dns = d.request.find((r) => clean(r.expression) === 'qname(geosite:category-ads-all)->reject');
  const ads = t.rules.find((r) => clean(r.expression) === 'domain(geosite:category-ads-all)->block');
  const udp = t.rules.filter((r) => /^l4proto\(udp\)&&dport\(443\).*->block$/.test(clean(r.expression)));
  const issues: string[] = [];
  for (const [title, rows] of [
    ['流量', t.rules],
    ['DNS 请求', d.request],
    ['DNS 响应', d.response],
  ] as const) {
    const seen = new Map<string, Rule>();
    for (const r of rows) {
      const [condition, target] = clean(r.expression).split('->');
      if (!target) continue;
      const prev = seen.get(condition);
      if (prev)
        issues.push(
          title +
            ' #' +
            prev.index +
            ' 与 #' +
            r.index +
            (clean(prev.expression) === clean(r.expression)
              ? ' 重复'
              : ' 条件相同但目标不同，后者可能无法命中'),
        );
      else seen.set(condition, r);
      const guard = title === '流量' ? ads : title === 'DNS 请求' ? dns : null;
      if (
        guard &&
        r.index < guard.index &&
        /^(dport|l4proto|sip|domain|qname)\(/.test(condition) &&
        !condition.includes('geosite:private') &&
        !['reject', 'block'].includes(target)
      )
        issues.push(title + ' #' + r.index + ' 先于广告规则，重叠时将优先命中。' + r.expression);
    }
  }
  const patterns = udp.map((r) => clean(r.expression));
  const quic = patterns.includes('l4proto(udp)&&dport(443)->block')
    ? '全部限制'
    : patterns.includes('l4proto(udp)&&dport(443)&&!dip(geoip:cn)->block')
      ? '境外限制'
      : udp.length
        ? '条件限制'
        : '未识别';
  return {
    dns,
    ads,
    quic,
    issues,
    traffic: t.rules,
    request: d.request,
    response: d.response,
    generation: t.generation_id,
    fallback: t.fallback?.outbound,
  };
}
export function checkDomain(input: string, d: Draft, services: Service[]) {
  const host = input.trim().toLowerCase().replace(/\.$/, '');
  if (!host) return '';
  if (!/^[a-z0-9.-]+\.[a-z]+$/.test(host)) return '请输入域名，不含协议或路径';
  for (const key of ['malware', 'deny', 'allow'] as const) {
    if (
      d[key]
        .toLowerCase()
        .split(/[\s,，]+/)
        .some((x) => x.replace(/\.$/, '') === host)
    )
      return key === 'allow' ? '白名单 · googledns / 通用代理' : '精确拒绝 · DNS 拒绝 / 流量阻断';
  }
  for (const r of services) {
    if (
      r.match
        .split(', ')
        .some((s) => s.startsWith('suffix: ') && (host === s.slice(8) || host.endsWith('.' + s.slice(8))))
    )
      return r.name + ' · ' + labels[d.targets[r.id] || r.target];
  }
  return '未命中显式域名，仍可能匹配 GeoSite 或 IP 规则';
}
export function planText(plan: Plan) {
  return [
    '# 新机片段 · 先核对节点别名、规则库、上游与手写规则，不可作为完整配置直接加载',
    '# group 内的附加分组',
    ...(plan.groups || []),
    '',
    '# dns.routing.request 内容（依赖 cndns 和 googledns）',
    ...plan.dns,
    '',
    '# routing 内置防环和私网直连后的内容（保留前置保护）',
    ...plan.traffic,
  ].join('\n');
}

// Validate and parse a serialized Draft JSON string (used by localStorage & cross-browser import).
export function parseDraftJSON(raw: string): Draft | null {
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return null;
    if (
      typeof parsed.dnsAds !== 'boolean' ||
      typeof parsed.trafficAds !== 'boolean' ||
      !['off', 'foreign', 'selected'].includes(parsed.quic) ||
      !Array.isArray(parsed.limited) ||
      !parsed.limited.every((v: unknown) => typeof v === 'string') ||
      !parsed.groups ||
      typeof parsed.groups !== 'object' ||
      Array.isArray(parsed.groups) ||
      !Object.values(parsed.groups).every((v) => typeof v === 'string') ||
      !parsed.targets ||
      typeof parsed.targets !== 'object' ||
      Array.isArray(parsed.targets) ||
      !Object.values(parsed.targets).every((v) => typeof v === 'string') ||
      typeof parsed.allow !== 'string' ||
      typeof parsed.deny !== 'string' ||
      typeof parsed.malware !== 'string'
    ) {
      return null;
    }
    return {
      dnsAds: parsed.dnsAds,
      trafficAds: parsed.trafficAds,
      quic: parsed.quic,
      limited: parsed.limited,
      groups: parsed.groups,
      targets: parsed.targets,
      allow: parsed.allow,
      deny: parsed.deny,
      malware: parsed.malware,
    };
  } catch {
    return null;
  }
}

// Only literal overlap with a standalone domain expression is evidence here.
// Device-, port- and IP-scoped exceptions are not universal service mappings.
export function relatedRules(service: Service, rules: Rule[]) {
  const terms = new Set(clean(service.match).split(','));
  return rules.filter(rule => {
    const match = /^domain\(([^()]+)\)->/.exec(clean(rule.expression));
    return match && match[1].split(',').some(term => terms.has(term));
  }).map(rule => '#' + rule.index + ' → ' + (rule.expression.split('->')[1]?.trim() || rule.outbound)).join(' · ');
}
