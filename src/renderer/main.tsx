import React, { useEffect, useRef, useState, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import type { AppView, ClientBridge, NodeView, TrafficView } from '../shared/view';
import type { Command, Preferences } from '../shared/schema';
import { messages, type ErrorCode } from '../shared/errors';
import { previewBridge } from './preview';
import { isWails, wailsBridge } from './wails';
import { Cosmos, ReactorRings, type CosmosMode } from './cosmos';
import './style.css';
declare global { interface Window { starrail?: ClientBridge; } }
const bridge = window.starrail ?? (isWails() ? wailsBridge() : previewBridge());
/** Windows draws the app name and icon in its own title bar; the page does not repeat them. */
const nativeTitle = /Windows NT/.test(navigator.userAgent);
// Only Apple's systems draw flag emoji; elsewhere the bundled flag font does (style.css).
if (!/Macintosh|Mac OS X|iPhone|iPad/.test(navigator.userAgent)) document.documentElement.classList.add('country-flags');

// One window, three things on it: connect, pick a node, see the plan. Everything else
// lives in the settings sheet. Most users never open it.

function Icon({ name, size = 20 }: { name: string; size?: number }) {
  const paths: Record<string, ReactNode> = {
    power: <><path d="M12 3v9"/><path d="M6.1 5.8a9 9 0 1 0 11.8 0"/></>,
    settings: <><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></>,
    chevron: <path d="m9 5 7 7-7 7"/>,
    back: <path d="m15 5-7 7 7 7"/>,
    check: <path d="m5 12 4 4L19 6"/>,
    close: <path d="m6 6 12 12M6 18 18 6"/>,
    search: <><circle cx="10" cy="10" r="6"/><path d="m15 15 5 5"/></>,
    sparkle: <path d="m12 3 2.5 6.5L21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5z"/>,
    info: <><circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10h.01"/></>,
    update: <><circle cx="12" cy="12" r="9"/><path d="M12 16.5v-9m-4 4 4-4 4 4"/></>,
    star: <path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1.1 6.2-5.6-2.9-5.6 2.9 1.1-6.2L3 9.6l6.2-.9z"/>,
    history: <><path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/><path d="M12 7v5l3 2"/></>,
    refresh: <><path d="M20 11a8 8 0 0 0-14.6-3.5"/><path d="M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.6 3.5"/><path d="M20 20v-4h-4"/></>,
    external: <><path d="M14 5h5v5"/><path d="m19 5-8 8"/><path d="M18 14v4a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h4"/></>,
  };
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{paths[name] ?? paths.info}</svg>;
}
function BrandMark({ size = 32 }: { size?: number }) {
  // A four-pointed star of starlight gold inside an orbit, on a deep-space tile.
  const id = `brand-${size}`;
  return <svg width={size} height={size} viewBox="0 0 40 40" aria-hidden="true">
    <defs>
      <radialGradient id={`${id}-sky`} cx=".5" cy=".3" r=".8"><stop offset="0" stopColor="#2a2f6b"/><stop offset="1" stopColor="#070918"/></radialGradient>
      <linearGradient id={`${id}-star`} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#fff6dc"/><stop offset=".55" stopColor="#efcd8c"/><stop offset="1" stopColor="#b98a3e"/></linearGradient>
    </defs>
    <rect width="40" height="40" rx="12" fill={`url(#${id}-sky)`}/>
    <rect x=".5" y=".5" width="39" height="39" rx="11.5" fill="none" stroke="rgb(239 205 140 / .35)"/>
    <ellipse cx="20" cy="20" rx="15" ry="6" fill="none" stroke="rgb(121 184 255 / .55)" strokeWidth=".9" transform="rotate(-24 20 20)"/>
    <path d="m20 6 2.6 10.4L33 20l-10.4 2.6L20 34l-2.6-11.4L7 20l10.4-3.6z" fill={`url(#${id}-star)`}/>
    <circle cx="32.5" cy="13.2" r="1.3" fill="#9fd0ff"/>
  </svg>;
}

const regions: Record<string, string> = {
  HK: '香港', TW: '台湾', JP: '日本', SG: '新加坡', US: '美国', KR: '韩国', GB: '英国', DE: '德国', NL: '荷兰', FR: '法国', CA: '加拿大', AU: '澳大利亚',
  MO: '澳门', IN: '印度', RU: '俄罗斯', TR: '土耳其', MY: '马来西亚', TH: '泰国', VN: '越南', PH: '菲律宾', ID: '印尼', AR: '阿根廷', BR: '巴西', EU: '欧洲',
  IT: '意大利', ES: '西班牙', SE: '瑞典', CH: '瑞士', PL: '波兰', FI: '芬兰', IE: '爱尔兰', AE: '阿联酋', IL: '以色列', ZA: '南非', MX: '墨西哥', NZ: '新西兰',
};
const flag = (code: string | null) => code && /^[A-Z]{2}$/.test(code) ? String.fromCodePoint(...[...code].map(c => 0x1F1E6 + c.charCodeAt(0) - 65)) : '🌐';
const regionName = (code: string | null) => code ? regions[code] ?? code : '其他';
/** Node names start with their flag; the flag is drawn separately. */
const label = (node: NodeView) => node.name.replace(/^\p{Regional_Indicator}{2}\s*/u, '') || node.name;
const latencyClass = (ms: number) => ms < 200 ? 'fast' : ms < 500 ? 'ok' : 'slow';

function remaining(expires: string | null, now: number, kind: string) {
  if (kind === 'unlimited') return { text: '长期有效', days: Infinity };
  if (!expires) return { text: '到期时间待确认', days: Infinity };
  const diff = Date.parse(expires) - now;
  if (diff <= 0) return { text: '已到期', days: 0 };
  if (diff < 86400000) return { text: `剩余 ${Math.ceil(diff / 3600000)} 小时`, days: 0 };
  return { text: `剩余 ${Math.ceil(diff / 86400000)} 天`, days: Math.ceil(diff / 86400000) };
}
/** The day in the computer's own time zone, e.g. 2026-12-03. */
const day = (iso: string) => { const d = new Date(iso); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
const gb = (value: bigint) => `${Number(value * 10n / 1073741824n) / 10} GB`;

type Action = 'nodes' | 'renew' | 'repair' | 'report' | 'connect' | 'tun' | 'sync';
/** Problems in the words a user understands, each with the one thing to try next. */
const problems: Partial<Record<ErrorCode, { text: string; action?: Action }>> = {
  CONNECT_TIMEOUT: { text: '这条线路连接超时，请换一条线路重试', action: 'nodes' },
  NO_COMPATIBLE_NODES: { text: '这条线路暂时用不了', action: 'nodes' },
  NO_AUTHORIZED_NODES: { text: '当前订阅没有可用线路，请刷新；仍为空请联系客服', action: 'sync' },
  ACCOUNT_EXPIRED: { text: '套餐已到期', action: 'renew' },
  QUOTA_EXHAUSTED: { text: '本期流量已用完', action: 'renew' },
  NO_SERVICE: { text: '账号还没有可用套餐', action: 'renew' },
  ACCOUNT_BANNED: { text: '账号暂不可用，请联系客服', action: 'report' },
  PERMISSION_REQUIRED: { text: '需要允许系统授权才能连接', action: 'connect' },
  COMPONENTS_UNAVAILABLE: { text: '网络组件需要修复，请修复后重新连接', action: 'repair' },
  NETWORK_RECOVERY_REQUIRED: { text: '系统网络设置还没恢复，请先修复网络', action: 'repair' },
  SYSTEM_PROXY_FAILED: { text: '没能设置系统代理', action: 'tun' },
  NETWORK_CONFLICT: { text: '网络正被其他会话占用，请关闭其他客户端或 VPN 后重试' },
  CONTROL_UNAVAILABLE: { text: '无法连接账号服务器，请检查网络后刷新', action: 'sync' },
  SNAPSHOT_EXPIRED: { text: '保存的线路信息已过期，需要联网刷新后再连接', action: 'sync' },
  CLOCK_UNTRUSTED: { text: '电脑时间不准，请校正后重试' },
  CANCELLED: { text: '已取消' },
  SUBSCRIPTION_INVALID: { text: '服务器返回的线路信息无法读取，请刷新；仍失败请上报问题', action: 'sync' },
  SUBSCRIPTION_CREDENTIAL_INVALID: { text: '订阅凭据已失效，请刷新线路信息', action: 'sync' },
  STORAGE_FAILED: { text: '设置未能保存，请检查磁盘空间和文件夹权限' },
  AUTH_INVALID: { text: '登录已失效，请重新登录' },
};
const actionLabels: Record<Action, string> = { nodes: '换个线路', renew: '去续费', repair: '修复', report: '上报问题', connect: '重新连接', tun: '改用 TUN 模式', sync: '刷新线路' };
const problem = (code: ErrorCode) => problems[code] ?? { text: messages[code], action: 'report' as Action };

// A sheet is a modal dialog, drawn over everything else on the page: a toast shown while
// one is open is drawn inside it, or it would sit underneath, unseen.
function Sheet({ title, children, close, action, toast }: { title: string; children: ReactNode; close(): void; action?: ReactNode; toast?: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { ref.current?.showModal(); return () => ref.current?.close(); }, []);
  return <dialog ref={ref} className="sheet" onCancel={close} aria-label={title}>
    <header><button className="icon-button" aria-label="返回" onClick={close}><Icon name="back"/></button><h2>{title}</h2>{action ?? <span/>}</header>
    <div className="sheet-body">{children}</div>
    {toast}
  </dialog>;
}

type AuthMode = 'login' | 'register' | 'reset';
/** The panel waits a minute before it sends another code to the same address. */
const CODE_INTERVAL = 60;

function Login({ state, busy, run, lastEmail }: { state: AppView; busy: string | null; run(command: Command): Promise<boolean>; lastEmail: string }) {
  const [mode, setMode] = useState<AuthMode>('login');
  const [email, setEmail] = useState(lastEmail);
  const [wait, setWait] = useState(0);
  useEffect(() => { if (wait <= 0) return; const id = setTimeout(() => setWait(wait - 1), 1000); return () => clearTimeout(id); }, [wait]);
  // Sign-up and reset run in the app; a panel that wants a captcha (or a build without
  // these calls) sends people to the website, as before.
  const enter = async (next: Exclude<AuthMode, 'login'>) => {
    setMode(next);
    const r = await bridge.command({ type: 'signup-config' }).catch(() => null);
    if (r && (r.error === 'CONFIGURATION_REQUIRED' || r.state.signup && !r.state.signup.inApp)) {
      setMode('login');
      if (state.links.website) void run({ type: 'open-link', link: 'website' });
    }
  };
  const signup = state.signup ?? { emailCode: true, inviteRequired: false, emailSuffixes: [], inApp: true };
  const domain = email.includes('@') ? email.slice(email.lastIndexOf('@') + 1).trim().toLowerCase() : '';
  const domainRefused = mode === 'register' && domain.includes('.') && signup.emailSuffixes.length > 0 && !signup.emailSuffixes.includes(domain);
  const needsCode = mode === 'reset' || signup.emailCode;
  const sendCode = async () => {
    const value = email.trim();
    if (!value || domainRefused) return;
    if (await run({ type: 'send-email-code', email: value, purpose: mode === 'reset' ? 'reset' : 'register' })) setWait(CODE_INTERVAL);
  };
  const submit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault(); const form = event.currentTarget; const data = new FormData(form);
    const value = String(data.get('email')).trim(), password = String(data.get('password'));
    const emailCode = String(data.get('emailCode') ?? '').trim();
    const command: Command = mode === 'login' ? { type: 'login', email: value, password }
      : mode === 'register' ? { type: 'register', email: value, password, emailCode, inviteCode: String(data.get('inviteCode') ?? '').trim() }
      : { type: 'reset-password', email: value, password, emailCode };
    void run(command).then(ok => { if (ok) form.reset(); });
  };
  const label = mode === 'login' ? (busy === 'login' ? '正在登录…' : '登录')
    : mode === 'register' ? (busy === 'register' ? '正在注册…' : '注册并登录')
    : busy === 'reset-password' ? '正在重置…' : '重置密码并登录';
  return <main className="login">
    <div className="reactor emblem"><ReactorRings/><BrandMark size={64}/></div>
    <h1>{state.brand}</h1>
    <p className="eyebrow" aria-hidden="true">Secure · Swift · Boundless</p>
    {mode !== 'login' && <h2 className="login-title">{mode === 'register' ? '注册账号' : '找回密码'}</h2>}
    <form key={mode} onSubmit={submit}>
      <input name="email" type="email" aria-label="邮箱" autoComplete="username" placeholder="邮箱" required maxLength={254} value={email} onChange={e => setEmail(e.target.value)}/>
      {domainRefused && <p className="warn" role="alert">只能用这些邮箱注册：{signup.emailSuffixes.join('、')}</p>}
      {mode !== 'login' && needsCode && <div className="code-row">
        <input name="emailCode" aria-label="邮箱验证码" autoComplete="one-time-code" inputMode="numeric" placeholder="邮箱验证码" required pattern="[0-9]{6}" maxLength={6}/>
        <button type="button" className="secondary" disabled={wait > 0 || busy === 'send-email-code' || !email.includes('@') || domainRefused} onClick={() => void sendCode()}>
          {busy === 'send-email-code' ? '正在发送…' : wait > 0 ? `${wait} 秒后重发` : '获取验证码'}
        </button>
      </div>}
      <input name="password" type="password" aria-label={mode === 'reset' ? '新密码' : '密码'} autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
        placeholder={mode === 'login' ? '密码' : mode === 'reset' ? '新密码（至少 8 位）' : '密码（至少 8 位）'} required minLength={mode === 'login' ? 1 : 8} maxLength={mode === 'login' ? 1024 : 64}/>
      {mode === 'register' && <input name="inviteCode" aria-label="邀请码" autoComplete="off" placeholder={signup.inviteRequired ? '邀请码' : '邀请码（选填）'} required={signup.inviteRequired} maxLength={64}/>}
      <button className="primary" disabled={!!busy || domainRefused}>{label}</button>
    </form>
    {mode === 'login'
      ? <p className="login-links"><button className="link" onClick={() => void enter('register')}>注册账号</button><span>·</span><button className="link" onClick={() => void enter('reset')}>忘记密码</button></p>
      : <p className="login-links"><button className="link" onClick={() => setMode('login')}>{mode === 'register' ? '已有账号？登录' : '返回登录'}</button></p>}
    {state.demo && <p className="muted">预览模式不能登录真实账号</p>}
  </main>;
}

/** The core refuses a second round of measurements for this long. */
const PROBE_INTERVAL = 15000;
let probedAt = 0;
/** One round measures 64 lines at most: the chosen line, favorites and recent lines go first. */
const probeOrder = (view: AppView) => {
  const first = new Set([view.selectedNode, view.actualNode, ...view.preferences.favoriteNodeIds, ...view.preferences.recentNodeIds]);
  const usable = view.nodes.filter(n => n.compatible);
  return [...usable.filter(n => first.has(n.id)), ...usable.filter(n => !first.has(n.id))].slice(0, 64).map(n => n.id);
};

function NodeSheet({ state, close, run, toast }: { state: AppView; close(): void; run(command: Command): Promise<boolean>; toast: ReactNode }) {
  const [search, setSearch] = useState('');
  const [tab, setTab] = useState<'all' | 'favorite' | 'recent'>('all');
  const [savingFavorite, setSavingFavorite] = useState(false);
  const favoritePending = useRef(false);
  const [refreshing, setRefreshing] = useState(false);
  const [cooling, setCooling] = useState(() => Date.now() - probedAt < PROBE_INTERVAL);
  useEffect(() => { if (!cooling) return; const id = setTimeout(() => setCooling(false), Math.max(0, probedAt + PROBE_INTERVAL - Date.now())); return () => clearTimeout(id); }, [cooling]);
  // The core probes nodes in isolation. A round that would be refused is not asked for.
  const probe = async (view: AppView) => {
    const ids = probeOrder(view);
    if (!ids.length || Date.now() - probedAt < PROBE_INTERVAL) return;
    probedAt = Date.now(); setCooling(true);
    await bridge.command({ type: 'probe-nodes', nodeIds: ids }).catch(() => undefined);
  };
  // Measure when the list opens.
  useEffect(() => { void probe(state); }, []);
  // Fetch the line list again, then measure the lines it now has.
  const refresh = async () => {
    if (refreshing || cooling) return;
    setRefreshing(true);
    try {
      if (!await run({ type: 'sync' })) return;
      const fresh = await bridge.command({ type: 'state' }).catch(() => null);
      await probe(fresh?.state ?? state);
    } finally { setRefreshing(false); }
  };
  const choose = (nodeId: string | null) => { close(); void run({ type: 'preferences', preferences: { ...state.preferences, nodeId } }); };
  const favorites = new Set(state.preferences.favoriteNodeIds);
  const recency = new Map(state.preferences.recentNodeIds.map((id, index) => [id, index]));
  const tabNodes = state.nodes.filter(n => tab === 'all' || (tab === 'favorite' ? favorites.has(n.id) : recency.has(n.id)))
    .sort((a, b) => tab === 'recent' ? (recency.get(a.id)! - recency.get(b.id)!) : 0);
  const visible = tabNodes.filter(n => !search || `${n.name} ${regionName(n.region)}`.toLowerCase().includes(search.toLowerCase()));
  const groups = new Map<string, NodeView[]>();
  for (const node of visible) { const key = tab === 'recent' ? 'recent' : node.region ?? ''; groups.set(key, [...groups.get(key) ?? [], node]); }
  const toggleFavorite = async (node: NodeView) => {
    if (favoritePending.current) return;
    favoritePending.current = true; setSavingFavorite(true);
    try { await run({ type: 'favorite-node', nodeId: node.id, favorite: !favorites.has(node.id) }); }
    finally { favoritePending.current = false; setSavingFavorite(false); }
  };
  return <Sheet title="选择线路" close={close} toast={toast} action={<button className={`icon-button ${refreshing ? 'spinning' : ''}`} aria-label="刷新线路" disabled={refreshing || cooling} onClick={() => void refresh()}><Icon name="refresh" size={18}/></button>}>
    <button className={`node-row auto ${state.selectedNode === null ? 'selected' : ''}`} onClick={() => choose(null)}>
      <span className="flag"><Icon name="sparkle"/></span><span className="node-name"><strong>自动选择</strong></span>
      {state.selectedNode === null && <Icon name="check" size={18}/>}
    </button>
    <div className="node-tabs" role="tablist" aria-label="线路筛选">
      {([['all', `全部 ${state.nodes.length}`, ''], ['favorite', `收藏 ${state.nodes.filter(n => favorites.has(n.id)).length}`, 'star'], ['recent', `最近 ${state.nodes.filter(n => recency.has(n.id)).length}`, 'history']] as const).map(([value, text, icon]) => <button key={value} role="tab" aria-selected={tab === value} className={tab === value ? 'on' : ''} onClick={() => setTab(value)}>{icon && <Icon name={icon} size={14}/>} {text}</button>)}
    </div>
    {state.nodes.length > 0 && <label className="search"><Icon name="search" size={16}/><input aria-label="搜索线路" placeholder="搜索地区或线路" value={search} onChange={e => setSearch(e.target.value)}/></label>}
    {[...groups].map(([region, nodes]) => <section key={region} className="node-group">
      <h3>{region === 'recent' ? '最近连接' : `${flag(region || null)} ${regionName(region || null)}`}</h3>
      {nodes.map(node => <div key={node.id} className="node-row-wrap">
        <button className={`node-row ${state.selectedNode === node.id ? 'selected' : ''}`} disabled={!node.compatible} onClick={() => choose(node.id)}>
          <span className="node-name"><strong>{label(node)}</strong>{!node.compatible && <small>暂不可用{node.reason ? `：${node.reason}` : ''}</small>}</span>
          <span className={`latency ${node.latency !== null ? latencyClass(node.latency) : ''}`}>{node.probe === 'testing' ? '测速中' : node.latency !== null ? `${Math.round(node.latency)} ms` : node.probe === 'timeout' ? '超时' : ''}</span>
          {state.selectedNode === node.id && <Icon name="check" size={18}/>}
        </button>
        <button className={`favorite-button ${favorites.has(node.id) ? 'on' : ''}`} aria-label={favorites.has(node.id) ? `取消收藏 ${label(node)}` : `收藏 ${label(node)}`} aria-pressed={favorites.has(node.id)} disabled={savingFavorite} onClick={() => void toggleFavorite(node)}><Icon name="star" size={17}/></button>
      </div>)}
    </section>)}
    {!visible.length && <p className="empty">{search ? '没有找到匹配的线路' : tab === 'favorite' ? '暂无收藏' : tab === 'recent' ? '暂无最近连接' : '暂无线路'}</p>}
  </Sheet>;
}

function ReportPanel({ state, run }: { state: AppView; run(command: Command): Promise<boolean> }) {
  const [note, setNote] = useState(''); const [copied, setCopied] = useState(false);
  const { status, code } = state.report;
  if (status === 'sent' && code) return <div className="report sent">
    <p>问题编号</p><strong className="code" aria-label="问题编号">{code}</strong>
    <button className="secondary" onClick={() => { void navigator.clipboard?.writeText(code).then(() => setCopied(true)); }}>{copied ? '已复制' : '复制编号'}</button>
    <p className="muted">把编号发给客服</p>
  </div>;
  if (!state.reportAvailable) return <div className="report"><p className="muted">导出诊断文件后发给客服</p><button className="secondary" onClick={() => void run({ type: 'diagnostics' })}>导出诊断文件</button></div>;
  return <div className="report">
    <textarea aria-label="问题描述" placeholder="遇到了什么问题？（可以不填）" maxLength={500} value={note} onChange={e => setNote(e.target.value)} disabled={status === 'sending'}/>
    <button className="primary" disabled={status === 'sending'} onClick={() => void run({ type: 'report', note })}>{status === 'sending' ? '正在检查网络并上传…' : '发送'}</button>
    {status === 'failed' && <p className="warn">发送失败。可以导出诊断文件发给客服：<button className="link" onClick={() => void run({ type: 'diagnostics' })}>导出</button></p>}
  </div>;
}

// New accounts need an invite code, so the account's own code is one tap away.
function InvitePanel({ state, run }: { state: AppView; run(command: Command): Promise<boolean> }) {
  const [copied, setCopied] = useState(false); const [failed, setFailed] = useState(false);
  const fetch = () => { setFailed(false); void run({ type: 'invite' }).then(ok => setFailed(!ok)); };
  useEffect(() => { if (!state.invite) fetch(); }, []);
  const invite = state.invite;
  if (!invite) return <div className="report">{failed ? <button className="secondary" onClick={fetch}>重试</button> : <p className="muted">正在获取邀请码…</p>}</div>;
  return <div className="report sent">
    <p>邀请码</p><strong className="code" aria-label="邀请码">{invite.code}</strong>
    <button className="secondary" onClick={() => { void navigator.clipboard?.writeText(invite.code).then(() => setCopied(true)); }}>{copied ? '已复制' : '复制邀请码'}</button>
    {invite.invited > 0 && <p className="muted">已邀请 {invite.invited} 人</p>}
  </div>;
}

function SettingsSheet({ state, busy, report, close, run, prefs, toast }: { state: AppView; busy: string | null; report: boolean; close(): void; run(command: Command): Promise<boolean>; prefs(change: Partial<Preferences>): void; toast: ReactNode }) {
  const [reporting, setReporting] = useState(report || state.report.status !== 'idle');
  const [inviting, setInviting] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const [repairing, setRepairing] = useState(false);
  // Repairing takes the connection down first; nothing is lost while there is none.
  const live = state.connection !== 'Disconnected' && state.connection !== 'RecoveryRequired';
  const download = state.download;
  return <Sheet title="设置" close={close} toast={toast}>
    {state.account && <div className="group"><div className="row"><span><strong>账号</strong></span><span className="value">{state.account.email}</span></div></div>}
    <div className="group">
      <div className="row appearance"><span><strong>外观</strong></span>
        <div className="segmented" role="radiogroup" aria-label="外观">
          {([['system', '跟随系统'], ['light', '亮色'], ['dark', '暗色']] as const).map(([theme, name]) => <button key={theme} role="radio" aria-checked={state.preferences.theme === theme} className={state.preferences.theme === theme ? 'on' : ''} onClick={() => prefs({ theme })}>{name}</button>)}
        </div>
      </div>
    </div>
    <div className="group">
      <div className="row"><span><strong>开机自动启动</strong></span><button role="switch" aria-checked={state.preferences.launchAtLogin} aria-label="开机自动启动" className={`toggle ${state.preferences.launchAtLogin ? 'on' : ''}`} onClick={() => prefs({ launchAtLogin: !state.preferences.launchAtLogin })}/></div>
      <div className="row"><span><strong>全局代理</strong></span><button role="switch" aria-checked={state.preferences.mode === 'global'} aria-label="全局代理" className={`toggle ${state.preferences.mode === 'global' ? 'on' : ''}`} onClick={() => prefs({ mode: state.preferences.mode === 'global' ? 'rule' : 'global' })}/></div>
    </div>
    {state.loggedIn && <div className="group">
      <button className="row" onClick={() => setInviting(!inviting)} aria-expanded={inviting}><span><strong>邀请好友</strong></span><Icon name="chevron" size={16}/></button>
      {inviting && <InvitePanel state={state} run={run}/>}
    </div>}
    <div className="group">
      <button className="row" onClick={() => setReporting(!reporting)} aria-expanded={reporting}><span><strong>上报问题</strong></span><Icon name="chevron" size={16}/></button>
      {reporting && <ReportPanel state={state} run={run}/>}
      {state.links.support && <button className="row" onClick={() => void run({ type: 'open-link', link: 'support' })}><span><strong>联系客服</strong></span><Icon name="external" size={16}/></button>}
    </div>
    <div className="group">
      <div className="row"><span><strong>检查更新</strong><small>{state.installing ? (download.status === 'downloading' ? `正在下载 ${Math.round(download.received / Math.max(1, download.total) * 100)}%` : '正在安装') : state.updateError ? state.update : download.status === 'ready' ? `新版本 ${download.version} 已下载` : state.update}</small></span>
        {download.version && download.status !== 'idle' && !state.installing ? <button className="secondary" onClick={() => void run({ type: 'install-update' })}>{state.manualUpdate ? '去下载' : download.status === 'failed' ? '重试' : '立即更新'}</button>
          : <button className="secondary" disabled={!!busy || state.installing || download.status === 'downloading'} onClick={() => void run({ type: 'check-update' })}>检查</button>}
      </div>
      <div className="row"><span><strong>手动下载安装包</strong></span><button className="secondary" onClick={() => void run({ type: 'open-download-page' })}>手动下载</button></div>
      <div className="row" role="group" aria-label="修复网络组件"><span><strong>{repairing ? '断开连接并修复？' : '修复网络组件'}</strong></span>
        {repairing ? <div className="confirm"><button className="secondary" onClick={() => setRepairing(false)}>取消</button><button className="secondary leave" onClick={() => { setRepairing(false); void run({ type: 'repair' }); }}>修复</button></div>
          : <button className="secondary" disabled={!!busy} onClick={() => { if (live) setRepairing(true); else void run({ type: 'repair' }); }}>修复</button>}
      </div>
      {state.links.help && <button className="row" onClick={() => void run({ type: 'open-link', link: 'help' })}><span><strong>使用帮助</strong></span><Icon name="external" size={16}/></button>}
    </div>
    {/* Asked first: logging out clears the session and the password has to be typed again. */}
    {state.loggedIn && (leaving
      ? <div className="group"><div className="row" role="group" aria-label="确认退出登录"><span><strong>退出登录？</strong></span>
        <div className="confirm"><button className="secondary" onClick={() => setLeaving(false)}>取消</button><button className="secondary leave" onClick={() => { close(); void run({ type: 'logout' }); }}>退出</button></div>
      </div></div>
      : <button className="danger" onClick={() => setLeaving(true)}>退出登录</button>)}
    <p className="version">{state.brand} {state.version}{state.environment === 'test' ? ' · 测试版' : ''}</p>
  </Sheet>;
}

/** How traffic reaches the line, and ad blocking: the two switches people actually flip. */
function ModeCard({ state, working, prefs }: { state: AppView; working: boolean; prefs(change: Partial<Preferences>): void }) {
  const tun = state.preferences.tunnel === 'tun';
  const choose = (tunnel: Preferences['tunnel']) => { if (tunnel !== state.preferences.tunnel) prefs({ tunnel }); };
  return <section className="card mode-card" aria-label="连接方式">
    <div className="segmented" role="radiogroup" aria-label="连接方式">
      <button role="radio" aria-checked={!tun} className={tun ? '' : 'on'} disabled={working} onClick={() => choose('proxy')}>系统代理</button>
      <button role="radio" aria-checked={tun} className={tun ? 'on' : ''} disabled={working} onClick={() => choose('tun')}>TUN 模式</button>
    </div>
    <p className="muted">{tun ? '接管所有软件，包括游戏和命令行 · 第一次需要管理员授权'
      : `浏览器和大多数软件走代理 · 不需要管理员授权${state.proxyPort ? ` · 本机端口 ${state.proxyPort}` : ''}`}</p>
    <div className="row"><span><strong>广告拦截</strong></span><button role="switch" aria-checked={state.preferences.adBlock} aria-label="广告拦截" className={`toggle ${state.preferences.adBlock ? 'on' : ''}`} onClick={() => prefs({ adBlock: !state.preferences.adBlock })}/></div>
  </section>;
}

/** Clash Party style: a new version stays on the home screen until installed, in one click. */
function UpdateCard({ state, run }: { state: AppView; run(command: Command): Promise<boolean> }) {
  const { status, version, received, total, error } = state.download;
  if ((!version || status === 'idle') && !state.updateError) return null;
  const percent = Math.min(100, Math.round(received / Math.max(1, total) * 100));
  const downloading = status === 'downloading';
  const detail = state.updateError ? state.update : state.manualUpdate ? '这个安装位置不能自动更新，请从官网下载'
    : state.installing ? (downloading ? `正在下载 ${percent}%` : '正在安装')
    : status === 'failed' ? error ?? '下载没有完成，可以重试'
    : status === 'ready' ? '已下载'
    : '';
  return <section className="card update-card" aria-label="推荐更新">
    <span className="update-icon"><Icon name="update"/></span>
    <span className="update-text">
      <span className="update-title"><span className="update-badge">{state.updateError ? '更新提示' : '推荐更新'}</span><strong>{version ? `新版本 ${version}` : '更新未完成'}</strong></span>
      {detail && <small aria-live="polite">{detail}</small>}
      {state.installing && <span className="progress" role="progressbar" aria-label="更新进度" aria-valuenow={downloading ? percent : 100} aria-valuemin={0} aria-valuemax={100}><span className={downloading ? '' : 'indeterminate'} style={{ width: `${downloading ? percent : 100}%` }}/></span>}
    </span>
    {!state.installing && <span className="update-actions">
      <button className="primary small" onClick={() => void run({ type: version ? 'install-update' : 'check-update' })}>{state.manualUpdate ? '去下载' : state.updateError || status === 'failed' ? '重试' : '立即更新'}</button>
      {(state.updateError || status === 'failed') && <button className="link" onClick={() => void run({ type: 'open-download-page' })}>手动下载</button>}
    </span>}
  </section>;
}

function Home({ state, traffic, busy, run, open, prefs }: { state: AppView; traffic: TrafficView | null; busy: string | null; run(command: Command): Promise<boolean>; open(sheet: 'nodes' | 'settings', report?: boolean): void; prefs(change: Partial<Preferences>): void }) {
  const connected = state.connection === 'Connected';
  const working = ['Preparing', 'Connecting', 'Switching', 'Reconnecting', 'Disconnecting'].includes(state.connection) || busy === 'connect';
  const recovery = state.connection === 'RecoveryRequired';
  const selected = state.nodes.find(n => n.id === state.selectedNode);
  const actual = state.nodes.find(n => n.id === state.actualNode);
  const shown = selected ?? (connected ? actual : undefined);
  const account = state.account;
  const left = remaining(account?.expiresAt ?? null, state.now, account?.expiryKind ?? 'unknown');
  const quota = account?.quotaKind === 'finite' && account.quotaBytes ? BigInt(account.quotaBytes) : 0n;
  const used = BigInt(account?.usedBytes ?? '0');
  const percent = quota > 0n ? Math.min(100, Number(used * 1000n / quota) / 10) : 0;
  // The operator's own words for a maintenance window come before any error it causes.
  const issue = connected ? null : state.maintenance ? { text: `维护中：${state.maintenance}` } as { text: string; action?: Action } : state.error ? problem(state.error) : null;
  const renewSoon = !!account && (left.days <= 7 || percent >= 90 || issue?.action === 'renew');
  const act = (action: Action) => {
    if (action === 'sync') { void run({ type: 'sync' }); return; }
    if (action === 'nodes') open('nodes'); else if (action === 'report') open('settings', true);
    else if (action === 'renew') void run({ type: 'open-link', link: 'renew' });
    else if (action === 'repair') void run({ type: 'repair' });
    else if (action === 'tun') void run({ type: 'preferences', preferences: { ...state.preferences, tunnel: 'tun' } }).then(ok => { if (ok) void run({ type: 'connect' }); });
    else void run({ type: 'connect' });
  };
  const toggle = () => void run({ type: recovery ? 'repair' : connected || working ? 'disconnect' : 'connect' });
  const status = connected ? (state.preferences.mode === 'global' ? '全局代理' : '智能分流') : working && state.preferences.tunnel === 'tun' && !state.helperReady ? '第一次使用 TUN 需要管理员授权' : '';
  return <main className="home">
    <UpdateCard state={state} run={run}/>
    {state.announcement && <p className="announcement" role="note">{state.announcement}</p>}
    <section className={`power ${connected ? 'on' : working ? 'working' : ''}`}>
      <div className="reactor">
        <ReactorRings/>
        <button className="power-button" aria-label={connected || working ? '断开连接' : recovery ? '修复网络' : '连接'} onClick={toggle}><Icon name="power" size={46}/></button>
      </div>
      <p className="eyebrow" aria-hidden="true">{connected ? 'Secure link · Online' : working ? (state.connection === 'Disconnecting' ? 'Powering down' : 'Establishing link') : recovery || issue ? 'System alert' : 'Standby'}</p>
      <h1 aria-live="polite">{connected ? '已连接' : working ? (state.connection === 'Disconnecting' ? '正在断开…' : '正在连接…') : recovery ? '网络需要修复' : '未连接'}</h1>
      {issue ? <p className="problem" role="status">{issue.text}{issue.action && <button className="link" onClick={() => act(issue.action!)}>{actionLabels[issue.action]}</button>}</p>
        : status && <p className="muted">{status}</p>}
      {connected && traffic && <p className="speed" aria-label={`上传 ${traffic.up}，下载 ${traffic.down}`}><span><b className="up">↑</b> {traffic.up}</span><span><b className="down">↓</b> {traffic.down}</span></p>}
    </section>
    <button className="card node-card" onClick={() => open('nodes')}>
      <span className="flag">{shown ? flag(shown.region) : <Icon name="sparkle"/>}</span>
      <span className="node-name"><small>线路<span aria-hidden="true"> · ROUTE</span></small><strong>{shown ? label(shown) : state.selectedNode ? '原线路已下线，请重新选择' : '自动选择'}</strong></span>
      {shown?.latency != null && <span className={`latency ${latencyClass(shown.latency)}`}>{Math.round(shown.latency)} ms</span>}
      <Icon name="chevron" size={18}/>
    </button>
    <ModeCard state={state} working={working} prefs={prefs}/>
    {account && <section className={`card plan-card ${renewSoon ? 'warn' : ''}`} aria-label="套餐">
      <div className="plan-line"><strong>{left.text}</strong>{quota > 0n && state.showTrafficSummary && <span>已用 {gb(used)} / {gb(quota)}</span>}</div>
      {quota > 0n && state.showTrafficSummary && <div className="progress" role="progressbar" aria-label="流量用量" aria-valuenow={percent} aria-valuemin={0} aria-valuemax={100}><span style={{ width: `${percent}%` }}/></div>}
      <div className="plan-line"><small>{account.planName}{account.expiryKind === 'finite' && account.expiresAt ? ` · ${day(account.expiresAt)} 到期` : ''}</small>
        {state.links.renew && <button className={renewSoon ? 'primary small' : 'link'} onClick={() => void run({ type: 'open-link', link: 'renew' })}>续费</button>}</div>
      {state.pendingRenewal && <button className="link" onClick={() => void run({ type: 'renewal-return' })}>已经续费？点这里刷新</button>}
    </section>}
  </main>;
}

function App() {
  const [state, setState] = useState<AppView | null>(null); const [sheet, setSheet] = useState<'nodes' | 'settings' | null>(null);
  const [busy, setBusy] = useState<string | null>(null); const [toast, setToast] = useState<string | null>(null); const [report, setReport] = useState(false);
  const [traffic, setTraffic] = useState<TrafficView | null>(null);
  // Kept for this run only, so logging out by mistake does not mean typing it again.
  const lastEmail = useRef('');
  useEffect(() => bridge.traffic?.(setTraffic), []);
  useEffect(() => { const unsubscribe = bridge.subscribe(setState); void bridge.command({ type: 'state' }).then(r => setState(r.state)).catch(() => setToast('客户端没有正常启动，请重新打开')); return unsubscribe; }, []);
  useEffect(() => { if (state) document.documentElement.dataset.theme = state.preferences.theme; }, [state?.preferences.theme]);
  useEffect(() => { if (!toast) return; const id = setTimeout(() => setToast(null), 5000); return () => clearTimeout(id); }, [toast]);
  const run = async (command: Command) => {
    setBusy(command.type);
    try {
      const r = await bridge.command(command); setState(r.state);
      // Connection problems are shown under the button with what to do next.
      // The panel's own words ("邀请码无效") say more than the generic text.
      if (r.ok && (command.type === 'login' || command.type === 'register' || command.type === 'reset-password')) lastEmail.current = command.email;
      if (!r.ok && r.error && command.type !== 'connect' && command.type !== 'report') setToast(['check-update', 'download-update', 'install-update'].includes(command.type) && r.state.updateError ? r.state.update : r.message || problem(r.error).text);
      return r.ok;
    } catch { setToast('操作没有完成，请重试'); return false; } finally { setBusy(null); }
  };
  const prefs = (change: Partial<Preferences>) => { if (state) void run({ type: 'preferences', preferences: { ...state.preferences, ...change } }); };
  const open = (next: 'nodes' | 'settings', reportOpen = false) => { setReport(reportOpen); setSheet(next); };
  const notice = toast && <div className="toast" role="alert"><span>{toast}</span><button className="icon-button" aria-label="关闭提示" onClick={() => setToast(null)}><Icon name="close" size={16}/></button></div>;
  const sky: CosmosMode = state?.connection === 'Connected' ? 'on' : state && (['Preparing', 'Connecting', 'Switching', 'Reconnecting'].includes(state.connection) || busy === 'connect') ? 'working' : 'idle';
  const backdrop = <><Cosmos mode={sky}/><div className="letterbox top" aria-hidden="true"/><div className="letterbox bottom" aria-hidden="true"/></>;
  if (!state) return <>{backdrop}<div className="loading"><BrandMark size={56}/><p>{toast ?? '正在打开…'}</p></div></>;
  return <>{backdrop}<div className="app">
    {/* Settings stay reachable signed out: that is when reporting, support and updates matter most. */}
    <header className={`topbar ${nativeTitle || !state.loggedIn ? 'compact' : ''}`}>{state.loggedIn && !nativeTitle && <span className="brand"><BrandMark size={24}/>{state.brand}</span>}{state.loggedIn && state.demo && <span className="chip">预览</span>}<button className="icon-button" aria-label="设置" onClick={() => open('settings')}><Icon name="settings"/></button></header>
    {state.loggedIn ? <Home state={state} traffic={traffic} busy={busy} run={run} open={open} prefs={prefs}/> : <><UpdateCard state={state} run={run}/><Login state={state} busy={busy} run={run} lastEmail={lastEmail.current}/></>}
    {sheet === 'nodes' && <NodeSheet state={state} close={() => setSheet(null)} run={run} toast={notice}/>}
    {sheet === 'settings' && <SettingsSheet state={state} busy={busy} report={report} close={() => setSheet(null)} run={run} prefs={prefs} toast={notice}/>}
    {!sheet && notice}
  </div></>;
}
createRoot(document.getElementById('root')!).render(<React.StrictMode><App/></React.StrictMode>);
