import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";

type CertificateStatus = "未配置" | "待签发" | "已生效" | "即将过期" | "已过期";
type NodeKmsStatus = CertificateStatus | "未关联";
type NodeType = "备份服务器" | "客户端";
type ToastTone = "success" | "warning" | "error" | "info";

type KmsService = {
  id: string;
  name: string;
  host: string;
  port: number;
  ca: string;
  note: string;
  owner: string;
};

type Certificate = { notBefore: number; notAfter: number; serial: string; fingerprint: string; algorithm: string };

// One binding per node × KMS: each KMS has its own local key, CSR and client certificate.
type Binding = { kmsId: string; cert?: Certificate; csrPending: boolean; pendingAlgorithm?: string; lastCheck?: { at: number; ok: boolean; message: string } };

type Node = { id: number; name: string; hostname: string; ip: string; fqdn: string; type: NodeType; online: boolean; os: string; version: string; group: string; owner: string; bindings: Binding[] };

type DrawerState = { nodeId: number; mode: "manage" | "associate"; kmsId?: string };
type ConfirmState = { title: string; message: string; confirmLabel: string; onConfirm: () => void };
type KmsDraft = { name: string; host: string; port: string; ca: string; note: string };

const DAY = 86_400_000;
const EXPIRY_WARNING_DAYS = 30;
const MAX_FILE_SIZE = 1024 * 1024;
const STATUS_PRIORITY: CertificateStatus[] = ["已过期", "即将过期", "待签发", "未配置", "已生效"];
const KEY_ALGORITHMS = ["RSA 2048", "RSA 3072", "RSA 4096", "ECC P-256", "SM2"];
const VALIDATION_STEPS = ["X.509 证书格式解析", "公私钥指纹匹配校验", "CA 信任链签名校验", "证书有效期校验"];
const OFFLINE_TIP = "节点离线，无法下发证书指令";

const randomHex = (bytes: number) => Array.from({ length: bytes }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, "0").toUpperCase()).join(":");
const pad = (value: number) => String(value).padStart(2, "0");
const formatDate = (time: number) => {
  const date = new Date(time);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
};
const timestamp = () => formatDate(Date.now()).replace(/\D/g, "");
const endpoint = (service: KmsService) => `${service.host}:${service.port}`;
const daysLeft = (cert: Certificate) => Math.ceil((cert.notAfter - Date.now()) / DAY);
const hasLocalKey = (binding: Binding) => Boolean(binding.cert || binding.csrPending);

function bindingStatus(binding: Binding): CertificateStatus {
  if (binding.cert) {
    const days = daysLeft(binding.cert);
    return days <= 0 ? "已过期" : days < EXPIRY_WARNING_DAYS ? "即将过期" : "已生效";
  }
  return binding.csrPending ? "待签发" : "未配置";
}

function nodeStatus(node: Node): NodeKmsStatus {
  if (!node.bindings.length) return "未关联";
  const statuses = node.bindings.map(bindingStatus);
  return STATUS_PRIORITY.find((status) => statuses.includes(status)) ?? "已生效";
}

const isCertValid = (binding: Binding) => ["已生效", "即将过期"].includes(bindingStatus(binding));
// Only nodes talk to KMS (KMIP over mTLS); the console never connects to KMS directly.
const isConnected = (node: Node, binding: Binding) => node.online && isCertValid(binding) && binding.lastCheck?.ok === true;

function certificateValidFor(days: number, algorithm = "RSA 2048"): Certificate {
  const notAfter = Date.now() + days * DAY - 1000;
  return { notBefore: notAfter - 365 * DAY, notAfter, serial: randomHex(8), fingerprint: randomHex(32), algorithm };
}

const initialServices: KmsService[] = [
  { id: "vault", name: "Vault Enterprise KMS", host: "vault-kms.corp.local", port: 5696, ca: "Vault Enterprise Root CA", note: "", owner: "admin" },
  { id: "thales", name: "Thales CipherTrust", host: "ciphertrust.corp.local", port: 5696, ca: "Thales Enterprise CA G2", note: "", owner: "admin" },
  { id: "entrust", name: "Entrust KeyControl", host: "keycontrol-dr.corp.local", port: 5696, ca: "Entrust Internal Root CA", note: "灾备中心", owner: "admin" },
  { id: "fortanix", name: "Fortanix DSM KMS", host: "fortanix-kms.corp.local", port: 5696, ca: "Fortanix DSM Root CA", note: "标准 KMIP 服务", owner: "admin" },
];

function createInitialNodes(): Node[] {
  const base = { owner: "admin", version: "9.1.7.0-16984" };
  return [
    { ...base, id: 1, name: "backup-srv-01", hostname: "i2box-backup01", ip: "10.20.1.10", fqdn: "backup-srv-01.corp.local", type: "备份服务器", online: true, os: "fos23.5.10.0-136.49.0.127.x86_64", group: "未分组", bindings: [
      { kmsId: "vault", cert: certificateValidFor(342), csrPending: false },
      { kmsId: "thales", cert: certificateValidFor(12), csrPending: false },
      { kmsId: "entrust", csrPending: true, pendingAlgorithm: "RSA 2048" },
      { kmsId: "fortanix", csrPending: false },
    ] },
    { ...base, id: 2, name: "db-prod-01", hostname: "oracledb-01", ip: "10.20.1.15", fqdn: "db-prod-01.corp.local", type: "客户端", online: true, os: "centos.7.6.x86_64", group: "核心数据库", bindings: [
      { kmsId: "vault", cert: certificateValidFor(287), csrPending: false },
      { kmsId: "entrust", csrPending: true, pendingAlgorithm: "RSA 3072" },
    ] },
    { ...base, id: 3, name: "db-prod-02", hostname: "oracledb-02", ip: "10.20.1.16", fqdn: "db-prod-02.corp.local", type: "客户端", online: true, os: "centos.7.6.x86_64", version: "9.1.7.0-16880", group: "核心数据库", bindings: [
      { kmsId: "vault", cert: certificateValidFor(342), csrPending: false },
      { kmsId: "thales", cert: certificateValidFor(12), csrPending: false },
    ] },
    { ...base, id: 4, name: "erp-app-01", hostname: "erp-app01", ip: "10.20.2.24", fqdn: "erp-app-01.corp.local", type: "客户端", online: false, os: "rhel.8.6.x86_64", group: "ERP 系统", bindings: [{ kmsId: "vault", csrPending: false }] },
    { ...base, id: 5, name: "fileserver-bj", hostname: "fs-bj01", ip: "10.30.4.8", fqdn: "fileserver-bj.corp.local", type: "客户端", online: true, os: "fos23.5.10.0-316.0.0.219.x86_64", group: "未分组", bindings: [
      { kmsId: "vault", cert: certificateValidFor(-4), csrPending: false },
      { kmsId: "thales", cert: certificateValidFor(163), csrPending: false },
    ] },
    { ...base, id: 6, name: "backup-srv-dr", hostname: "i2box-dr01", ip: "10.80.1.10", fqdn: "backup-srv-dr.corp.local", type: "备份服务器", online: true, os: "fos23.5.10.0-316.0.0.219.x86_64", group: "未分组", bindings: [] },
    { ...base, id: 7, name: "oracle-fin-01", hostname: "oracledb-fin", ip: "10.20.3.61", fqdn: "oracle-fin-01.corp.local", type: "客户端", online: true, os: "centos.7.6.x86_64", group: "核心数据库", bindings: [
      { kmsId: "vault", cert: certificateValidFor(187), csrPending: false },
      { kmsId: "thales", cert: certificateValidFor(221, "ECC P-256"), csrPending: false },
    ] },
  ];
}

const statusTone: Record<NodeKmsStatus, { badge: string; dot: string; text: string; panel: string }> = {
  未关联: { badge: "border-slate-200 bg-slate-50 text-slate-500", dot: "bg-slate-300", text: "text-slate-500", panel: "bg-slate-50" },
  未配置: { badge: "border-slate-200 bg-slate-50 text-slate-500", dot: "bg-slate-400", text: "text-slate-500", panel: "bg-slate-50" },
  待签发: { badge: "border-blue-200 bg-blue-50 text-blue-500", dot: "bg-blue-500", text: "text-blue-500", panel: "bg-blue-50" },
  已生效: { badge: "border-emerald-100 bg-emerald-50 text-emerald-600", dot: "bg-emerald-500", text: "text-emerald-600", panel: "bg-emerald-50" },
  即将过期: { badge: "border-amber-100 bg-amber-50 text-amber-600", dot: "bg-amber-500", text: "text-amber-600", panel: "bg-amber-50" },
  已过期: { badge: "border-red-100 bg-red-50 text-red-500", dot: "bg-red-500", text: "text-red-500", panel: "bg-red-50" },
};

const toastStyle: Record<ToastTone, string> = {
  success: "border-emerald-100 bg-emerald-50 text-emerald-600",
  warning: "border-amber-100 bg-amber-50 text-amber-600",
  error: "border-red-100 bg-red-50 text-red-500",
  info: "border-slate-200 bg-slate-50 text-slate-600",
};

type Page = "nodes" | "kms" | "backup-rule" | "restore-task" | "restore-drill";
type MenuItem = { key: string; label: string; icon?: string; page?: Page; children?: MenuItem[] };

const MENU: MenuItem[] = [
  { key: "overview", label: "总览", icon: "home" },
  { key: "report", label: "统计报表", icon: "report" },
  { key: "message", label: "消息中心", icon: "message" },
  { key: "resource", label: "资源管理", icon: "settings", children: [
    { key: "dr-resource", label: "容灾备份资源", children: [
      { key: "nodes", label: "节点管理", page: "nodes" },
      { key: "cluster", label: "生产集群" },
      { key: "dto", label: "DTO 主机" },
      { key: "nas", label: "NAS设备" },
    ] },
    { key: "container", label: "容器集群" },
    { key: "group", label: "业务组管理" },
    { key: "grant", label: "资源授权" },
  ] },
  { key: "storage", label: "存储管理", icon: "storage" },
  { key: "dr", label: "容灾&迁移", icon: "list" },
  { key: "backup", label: "备份&恢复", icon: "monitor", children: [
    { key: "application-protection", label: "应用保护", children: [
      { key: "backup-rule", label: "备份规则", page: "backup-rule" },
      { key: "restore-task", label: "恢复任务", page: "restore-task" },
      { key: "restore-drill", label: "恢复演练", page: "restore-drill" },
    ] },
  ] },
  { key: "cloud", label: "云灾备", icon: "cloud" },
  { key: "security", label: "安全管理", icon: "shield", children: [
    { key: "data-security", label: "备份数据安全" },
    { key: "credential", label: "凭据管理" },
    { key: "kms", label: "KMS管理", page: "kms" },
  ] },
  { key: "system", label: "系统管理", icon: "grid" },
];

const BREADCRUMB: Record<Page, string[]> = {
  nodes: ["总览", "资源管理", "节点管理"],
  kms: ["总览", "安全管理", "KMS管理"],
  "backup-rule": ["总览", "备份&恢复", "备份规则 · 新建"],
  "restore-task": ["总览", "备份&恢复", "恢复任务 · 新建"],
  "restore-drill": ["总览", "备份&恢复", "恢复演练 · 新建"],
};

function Icon({ name, size = 18 }: { name: string; size?: number }) {
  const paths: Record<string, ReactNode> = {
    grid: <><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></>,
    server: <><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".6" fill="currentColor"/><circle cx="7" cy="17" r=".6" fill="currentColor"/></>,
    shield: <path d="M12 3 4.5 6v5.3c0 4.7 3.2 8 7.5 9.7 4.3-1.7 7.5-5 7.5-9.7V6L12 3Z"/>,
    database: <><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/></>,
    settings: <><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6v.2h-4V21a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H2.8v-4H3a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.6v-.2h4V3a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.2v4H21a1.7 1.7 0 0 0-1.6 1Z"/></>,
    search: <><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></>,
    key: <><circle cx="8" cy="15" r="4"/><path d="m11 12 8-8M16 7l2 2M13.5 9.5l2 2"/></>,
    upload: <><path d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5"/><path d="M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/></>,
    download: <><path d="M12 4v12m0 0 4.5-4.5M12 16l-4.5-4.5"/><path d="M4 19v1h16v-1"/></>,
    chevron: <path d="m9 18 6-6-6-6"/>,
    bell: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/></>,
    close: <path d="m6 6 12 12M18 6 6 18"/>,
    check: <path d="m5 12 4 4L19 6"/>,
    alert: <><path d="M12 3 2 20h20L12 3Z"/><path d="M12 10v4M12 17h.01"/></>,
    copy: <><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></>,
    file: <><path d="M6 3h8l4 4v14H6V3Z"/><path d="M14 3v5h4M9 13h6M9 17h4"/></>,
    home: <><path d="M3 11 12 4l9 7"/><path d="M5 10v10h14V10"/></>,
    fold: <path d="M4 6h16M11 12h9M4 18h16M7.5 9 4.5 12l3 3"/>,
    user: <><circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/></>,
    lock: <><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></>,
    theme: <rect x="5" y="5" width="14" height="14" rx="2" fill="currentColor"/>,
    language: <><path d="M4 5h9M8.5 3v2M6 5c0 4 3 7 7 8M11 5c0 4-3 7-7 8"/><path d="m13 21 4-9 4 9M14.5 18h5"/></>,
    help: <><circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.7M12 17h.01"/></>,
    report: <><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M8 16v-4M12 16V8M16 16v-6"/></>,
    message: <><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/></>,
    storage: <><rect x="3" y="5" width="18" height="6" rx="1"/><rect x="3" y="13" width="18" height="6" rx="1"/></>,
    list: <><rect x="4" y="3" width="16" height="18" rx="1"/><path d="M8 8h8M8 12h8M8 16h8"/></>,
    monitor: <><rect x="3" y="4" width="18" height="12" rx="1"/><path d="M8 20h8M12 16v4"/></>,
    cloud: <path d="M7 18a4 4 0 0 1-.5-8 6 6 0 0 1 11.5 1.5A3.5 3.5 0 0 1 17.5 18Z"/>,
    refresh: <path d="M20 11a8 8 0 0 0-14.9-3M4 4v4h4M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4"/>,
    filter: <path d="M4 5h16l-6 7v6l-4 2v-8L4 5Z"/>,
    caret: <path d="m7 10 5 5 5-5"/>,
    sort: <path d="m8 9 4-4 4 4M8 15l4 4 4-4"/>,
    "check-circle": <><circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/></>,
    info: <><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></>,
  };
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{paths[name]}</svg>;
}

function StatusBadge({ status, binding }: { status: NodeKmsStatus; binding?: Binding }) {
  const days = binding?.cert ? daysLeft(binding.cert) : undefined;
  return <span className={`el-tag ${statusTone[status].badge}`}>
    <span className={`h-1.5 w-1.5 rounded-full ${statusTone[status].dot}`}/>
    {status}{days !== undefined && days > 0 ? ` · 剩余 ${days} 天` : ""}
  </span>;
}

function App() {
  const [services, setServices] = useState<KmsService[]>(initialServices);
  const [nodes, setNodes] = useState<Node[]>(createInitialNodes);
  const [page, setPage] = useState<Page>("nodes");
  const [collapsed, setCollapsed] = useState(false);
  const [selected, setSelected] = useState<number[]>([]);
  const [drawer, setDrawer] = useState<DrawerState | null>(null);
  const [csrTarget, setCsrTarget] = useState<{ nodeIds: number[]; kmsId?: string } | null>(null);
  const [importTarget, setImportTarget] = useState<{ nodeId: number; kmsId: string } | null>(null);
  const [kmsForm, setKmsForm] = useState<{ id?: string } | null>(null);
  const [associateFor, setAssociateFor] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<ConfirmState | null>(null);
  const [globalKmsId, setGlobalKmsId] = useState(initialServices[0].id);
  const [toast, setToast] = useState<{ message: string; tone: ToastTone } | null>(null);
  const toastTimer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(toastTimer.current), []);

  const showToast = (message: string, tone: ToastTone = "success") => {
    window.clearTimeout(toastTimer.current);
    setToast({ message, tone });
    toastTimer.current = window.setTimeout(() => setToast(null), 3600);
  };

  const bindingStatuses = nodes.flatMap((node) => node.bindings.map(bindingStatus));
  const countStatus = (status: CertificateStatus) => bindingStatuses.filter((item) => item === status).length;
  const alertCount = countStatus("即将过期") + countStatus("已过期");

  const findNode = (id: number) => nodes.find((node) => node.id === id);
  const findService = (id: string) => services.find((service) => service.id === id);
  const unavailable = (label: string) => showToast(`「${label}」不在本原型演示范围内`, "info");
  const offlineMessage = (node: Node) => `无法连接至目标节点 ${node.name}，请检查节点 Agent 服务状态及网络连通性后重试。`;

  const updateBinding = (nodeId: number, kmsId: string, update: (binding: Binding) => Binding) =>
    setNodes((list) => list.map((node) => node.id !== nodeId ? node : { ...node, bindings: node.bindings.map((binding) => binding.kmsId === kmsId ? update(binding) : binding) }));

  const openDrawer = (nodeId: number, kmsId?: string) => {
    const node = findNode(nodeId);
    if (!node) return;
    setDrawer({ nodeId, mode: node.bindings.length ? "manage" : "associate", kmsId: kmsId ?? node.bindings[0]?.kmsId });
  };

  const openCsr = (nodeIds: number[], kmsId?: string) => {
    const targets = nodes.filter((node) => nodeIds.includes(node.id));
    if (!targets.length) return;
    if (targets.length === 1) {
      const [node] = targets;
      if (!node.online) return showToast(offlineMessage(node), "error");
      if (!node.bindings.length) {
        showToast(`节点 ${node.name} 尚未关联 KMS，请先完成关联`, "warning");
        openDrawer(node.id);
        return;
      }
    }
    setCsrTarget({ nodeIds: targets.map((node) => node.id), kmsId });
  };

  const openImport = (nodeId: number, kmsId: string) => {
    const node = findNode(nodeId);
    if (!node) return;
    if (!node.online) return showToast(offlineMessage(node), "error");
    setImportTarget({ nodeId, kmsId });
  };

  const submitCsr = (nodeIds: number[], kmsId: string, algorithm: string) => {
    setNodes((list) => list.map((node) => !nodeIds.includes(node.id) ? node : { ...node, bindings: node.bindings.map((binding) => binding.kmsId === kmsId ? { ...binding, csrPending: true, pendingAlgorithm: algorithm } : binding) }));
    // 以实际生成 CSR 的节点数判断打包方式，避免选中多个但仅一个可生成时误判
    const isBatch = nodeIds.length > 1;
    const fileName = isBatch ? `nodes_kmip_csr_${timestamp()}.zip` : `${findNode(nodeIds[0])?.name}_${kmsId}_kmip.csr`;
    setCsrTarget(null);
    if (isBatch) setSelected([]);
    showToast(`已为 ${nodeIds.length} 个节点生成 ${findService(kmsId)?.name} 的 CSR：${fileName}`);
  };

  const submitImport = (nodeId: number, kmsId: string) => {
    const node = findNode(nodeId);
    const binding = node?.bindings.find((item) => item.kmsId === kmsId);
    const cert = certificateValidFor(365, binding?.pendingAlgorithm ?? binding?.cert?.algorithm ?? "RSA 2048");
    updateBinding(nodeId, kmsId, (item) => ({ ...item, cert, csrPending: false, pendingAlgorithm: undefined }));
    setImportTarget(null);
    if (daysLeft(cert) < EXPIRY_WARNING_DAYS) showToast("证书已启用，但有效期不足 30 天，请及时重新生成 CSR 并人工申请新证书。", "warning");
    else showToast(`${node?.name} 的 ${findService(kmsId)?.name} 客户端证书已启用`);
  };

  const associateNodes = (nodeIds: number[], kmsId: string) => {
    setNodes((list) => list.map((node) => nodeIds.includes(node.id) && !node.bindings.some((binding) => binding.kmsId === kmsId) ? { ...node, bindings: [...node.bindings, { kmsId, csrPending: false }] } : node));
  };

  const requestUnbind = (node: Node, kmsId: string) => {
    const service = findService(kmsId);
    const binding = node.bindings.find((item) => item.kmsId === kmsId);
    setConfirm({
      title: "解除 KMS 关联",
      message: `确定解除 ${node.name} 与 ${service?.name} 的关联吗？${binding && hasLocalKey(binding) ? "该绑定的本地私钥、CSR 与客户端证书将被删除，依赖此 KMS 的加密备份任务将无法继续。" : ""}`,
      confirmLabel: "解除关联",
      onConfirm: () => {
        setNodes((list) => list.map((item) => item.id !== node.id ? item : { ...item, bindings: item.bindings.filter((b) => b.kmsId !== kmsId) }));
        setDrawer((current) => {
          if (!current || current.nodeId !== node.id) return current;
          const remaining = node.bindings.filter((b) => b.kmsId !== kmsId);
          return { ...current, mode: remaining.length ? "manage" : "associate", kmsId: remaining[0]?.kmsId };
        });
        showToast(`已解除 ${node.name} 与 ${service?.name} 的关联`);
      },
    });
  };

  const requestDeleteKms = (service: KmsService) => {
    const references = nodes.filter((node) => node.bindings.some((binding) => binding.kmsId === service.id)).length;
    if (references) return showToast(`${service.name} 仍被 ${references} 个节点引用，请先解除节点关联后再删除。`, "error");
    setConfirm({
      title: "删除 KMS",
      message: `确定删除 ${service.name} 吗？删除后将无法通过该 KMS 获取加密密钥。`,
      confirmLabel: "删除",
      onConfirm: () => {
        setServices((list) => list.filter((item) => item.id !== service.id));
        showToast(`已删除 ${service.name}`);
      },
    });
  };

  const saveKms = (draft: KmsDraft, id?: string) => {
    const values = { name: draft.name.trim(), host: draft.host.trim(), port: Number(draft.port), note: draft.note.trim() };
    if (id) {
      setServices((list) => list.map((service) => {
        if (service.id !== id) return service;
        // 已被节点引用的 KMS：访问地址、端口、CA 根证书已下发至节点，禁止变更
        const referenced = nodes.some((node) => node.bindings.some((binding) => binding.kmsId === id));
        return referenced
          ? { ...service, name: values.name, note: values.note }
          : { ...service, ...values, ca: draft.ca || service.ca };
      }));
      showToast(`${values.name} 配置已更新`);
    } else {
      const newId = `kms-${Date.now()}`;
      setServices((list) => [...list, { id: newId, ...values, ca: draft.ca, owner: "admin" }]);
      setGlobalKmsId(newId);
      showToast(`${values.name} 已添加，可为节点关联此 KMS`);
    }
    setKmsForm(null);
  };

  const testBinding = (nodeId: number, kmsId: string) => {
    const node = findNode(nodeId);
    const service = findService(kmsId);
    const binding = node?.bindings.find((item) => item.kmsId === kmsId);
    if (!node || !service || !binding) return;
    if (!node.online) return showToast(offlineMessage(node), "error");
    if (!isCertValid(binding)) return showToast(`${node.name} 的客户端证书无效或已过期，无法与 ${service.name} 建立 mTLS 连接，请先重新申请并导入有效证书。`, "error");
    updateBinding(nodeId, kmsId, (item) => ({ ...item, lastCheck: { at: Date.now(), ok: true, message: "KMIP 握手成功" } }));
    showToast(`由节点 ${node.name} 发起的 ${service.name}（${endpoint(service)}）连接测试通过`);
  };

  const drawerNode = drawer ? findNode(drawer.nodeId) : undefined;
  const csrNodes = csrTarget ? nodes.filter((node) => csrTarget.nodeIds.includes(node.id)) : [];
  const importNode = importTarget ? findNode(importTarget.nodeId) : undefined;
  const importBinding = importNode?.bindings.find((binding) => binding.kmsId === importTarget?.kmsId);
  const importService = importTarget ? findService(importTarget.kmsId) : undefined;
  const editingService = kmsForm?.id ? findService(kmsForm.id) : undefined;
  const associateService = associateFor ? findService(associateFor) : undefined;
  const activeGlobalId = services.some((service) => service.id === globalKmsId) ? globalKmsId : services[0]?.id;

  return (
    <div className="min-h-screen bg-[#f2f3f5] text-slate-800">
      <Sidebar collapsed={collapsed} page={page} onToggle={() => setCollapsed(!collapsed)} onNavigate={setPage} onUnavailable={unavailable}/>
      <div className={`min-h-screen pb-10 transition-[margin] duration-200 ${collapsed ? "ml-16" : "ml-[230px]"}`}>
        <header className="sticky top-0 z-20 flex h-[60px] items-center justify-between bg-white px-7 shadow-[0_2px_6px_rgba(0,0,0,.06)]">
          <div className="flex min-w-0 items-center gap-7">
            <button onClick={() => setPage("nodes")} className="flex h-10 shrink-0 items-center gap-2 rounded border border-slate-200 bg-slate-50 px-4 text-[14px] text-slate-600 hover:text-blue-500"><Icon name="home" size={16}/>工作台</button>
            <span className="truncate text-[14px] text-slate-500">许可证将在 2027-12-10 过期</span>
          </div>
          <div className="flex shrink-0 items-center gap-6 text-[14px] text-slate-600">
            <HeaderItem icon="user" label="admin" onClick={() => unavailable("用户中心")}/>
            <HeaderItem icon="lock" label="锁定" onClick={() => unavailable("锁定")}/>
            <HeaderItem icon="theme" label="主题" iconClassName="text-blue-500" onClick={() => unavailable("主题")}/>
            <HeaderItem icon="language" label="语言" onClick={() => unavailable("语言")}/>
            <button onClick={() => setPage("kms")} title={alertCount ? `${alertCount} 个 KMS 证书告警` : "暂无告警"} className="relative flex items-center gap-1.5 hover:text-blue-500">
              <Icon name="bell" size={16}/>通知
              {alertCount > 0 && <span className="absolute -right-3.5 -top-2.5 min-w-[18px] rounded-full bg-red-500 px-1.5 text-center text-[11px] leading-[18px] text-white">{alertCount}</span>}
            </button>
            <HeaderItem icon="download" label="节点包" onClick={() => unavailable("节点包")}/>
            <HeaderItem icon="settings" label="设置" onClick={() => unavailable("设置")}/>
            <button aria-label="帮助" title="帮助" onClick={() => unavailable("帮助")} className="hover:text-blue-500"><Icon name="help" size={17}/></button>
          </div>
        </header>

        <nav aria-label="面包屑" className="flex h-[52px] items-center border-b border-slate-200 bg-slate-50 px-7 text-[14px]">
          {BREADCRUMB[page].map((item, index, list) => <span key={item} className="flex items-center">
            {index > 0 && <span className="mx-2.5 text-slate-300">/</span>}
            <span className={index === list.length - 1 ? "text-blue-500" : "font-semibold text-slate-800"}>{item}</span>
          </span>)}
        </nav>

        <main className="p-3">
          {page === "nodes" ? <NodesPage
            nodes={nodes}
            selected={selected}
            onSelectedChange={setSelected}
            onOpenKms={openDrawer}
            onCsr={openCsr}
            onToast={showToast}
          /> : page === "kms" ? <KmsManagementPage
            services={services}
            nodes={nodes}
            activeId={activeGlobalId}
            onSelect={setGlobalKmsId}
            onCreate={() => setKmsForm({})}
            onEdit={(id) => setKmsForm({ id })}
            onDelete={requestDeleteKms}
            onTestBinding={testBinding}
            onAssociate={setAssociateFor}
            onCsr={(nodeId, kmsId) => openCsr([nodeId], kmsId)}
            onImport={openImport}
            onUnbind={(nodeId, kmsId) => { const node = findNode(nodeId); if (node) requestUnbind(node, kmsId); }}
            onToast={showToast}
          /> : page === "backup-rule" ? <BackupRulePage services={services} nodes={nodes} onToast={showToast}/>
            : page === "restore-drill" ? <RestoreDrillPage onToast={showToast}/>
            : <RestoreTaskPage onToast={showToast}/>}
        </main>

        <footer className={`fixed bottom-0 right-0 z-20 flex h-8 items-center justify-between border-t border-slate-200 bg-white px-11 text-[12px] transition-[left] duration-200 ${collapsed ? "left-16" : "left-[230px]"}`}>
          <div className="flex gap-4 text-blue-500">
            <button onClick={() => unavailable("异步调用")} className="flex items-center gap-1.5 hover:text-blue-400"><i className="h-2 w-2 rounded-full bg-blue-500"/>异步调用</button>
            <button onClick={() => unavailable("同步调用日志")} className="flex items-center gap-1.5 hover:text-blue-400"><i className="h-2 w-2 rounded-full bg-blue-500"/>同步调用日志</button>
          </div>
          <span className="text-slate-800">版本 9.1.7.0</span>
        </footer>
      </div>

      {drawer && drawerNode && <NodeKmsDrawer
        key={drawerNode.id}
        node={drawerNode}
        services={services}
        mode={drawer.mode}
        kmsId={drawer.kmsId}
        onModeChange={(mode) => setDrawer({ ...drawer, mode })}
        onSelectKms={(kmsId) => setDrawer({ ...drawer, mode: "manage", kmsId })}
        onClose={() => setDrawer(null)}
        onAssociate={(kmsId) => {
          associateNodes([drawerNode.id], kmsId);
          setDrawer({ ...drawer, mode: "manage", kmsId });
          showToast(`已关联 ${findService(kmsId)?.name}，请继续生成 CSR 或导入证书`);
        }}
        onCsr={(kmsId) => openCsr([drawerNode.id], kmsId)}
        onImport={(kmsId) => openImport(drawerNode.id, kmsId)}
        onUnbind={(kmsId) => requestUnbind(drawerNode, kmsId)}
        onTest={(kmsId) => testBinding(drawerNode.id, kmsId)}
        onExportCertificate={(service) => showToast(`已导出客户端证书 ${drawerNode.name}_${service.id}_client.crt`)}
      />}

      {csrTarget && csrNodes.length > 0 && <CsrModal targets={csrNodes} services={services} initialKmsId={csrTarget.kmsId} onClose={() => setCsrTarget(null)} onSubmit={submitCsr}/>}

      {importTarget && importNode && importBinding && importService && <ImportModal node={importNode} service={importService} binding={importBinding} onClose={() => setImportTarget(null)} onSubmit={() => submitImport(importNode.id, importService.id)}/>}

      {kmsForm && (!kmsForm.id || editingService) && <KmsFormModal service={editingService} services={services} referenceCount={editingService ? nodes.filter((node) => node.bindings.some((binding) => binding.kmsId === editingService.id)).length : 0} onClose={() => setKmsForm(null)} onSave={(draft) => saveKms(draft, editingService?.id)}/>}

      {associateService && <AssociateNodesModal
        service={associateService}
        candidates={nodes.filter((node) => !node.bindings.some((binding) => binding.kmsId === associateService.id))}
        onClose={() => setAssociateFor(null)}
        onConfirm={(nodeIds) => {
          associateNodes(nodeIds, associateService.id);
          setAssociateFor(null);
          showToast(`已将 ${nodeIds.length} 个节点关联到 ${associateService.name}`);
        }}
      />}

      {confirm && <ConfirmModal {...confirm} onClose={() => setConfirm(null)} onConfirm={() => { confirm.onConfirm(); setConfirm(null); }}/>}

      {toast && <div role="status" className={`fixed left-1/2 top-5 z-[80] flex max-w-[600px] -translate-x-1/2 items-center gap-2.5 rounded border px-4 py-3 text-[13px] shadow-[0_4px_12px_rgba(0,0,0,.08)] ${toastStyle[toast.tone]}`}>
        <span className="shrink-0"><Icon name={toast.tone === "success" ? "check-circle" : toast.tone === "info" ? "info" : "alert"} size={16}/></span>{toast.message}
      </div>}
    </div>
  );
}

function Sidebar({ collapsed, page, onToggle, onNavigate, onUnavailable }: { collapsed: boolean; page: Page; onToggle: () => void; onNavigate: (page: Page) => void; onUnavailable: (label: string) => void }) {
  const [open, setOpen] = useState<Record<string, boolean>>({ resource: true, "dr-resource": true, backup: true, "application-protection": true, security: true });
  const containsPage = (item: MenuItem): boolean => item.page === page || Boolean(item.children?.some(containsPage));
  const firstPage = (item: MenuItem): Page | undefined => item.page ?? item.children?.map(firstPage).find(Boolean);

  const activate = (item: MenuItem) => {
    if (item.children) setOpen((current) => ({ ...current, [item.key]: !current[item.key] }));
    else if (item.page) onNavigate(item.page);
    else onUnavailable(item.label);
  };

  const renderItem = (item: MenuItem, depth: number): ReactNode => {
    const active = item.page === page;
    const expanded = Boolean(open[item.key]);
    const indent = (depth === 0 ? 28 : depth === 1 ? 60 : 74) - (active ? 12 : 0);
    return <div key={item.key} className={depth === 0 && item.children && expanded && containsPage(item) ? "bg-slate-50 py-1" : ""}>
      <button onClick={() => activate(item)} aria-expanded={item.children ? expanded : undefined} aria-current={active ? "page" : undefined} style={{ paddingLeft: indent }}
        className={`flex h-8 items-center gap-3 pr-6 text-left text-[14px] ${active ? "mx-3 w-[calc(100%-24px)] rounded-full bg-blue-500 text-white" : "w-full text-slate-700 hover:text-blue-500"}`}>
        {depth === 0 && item.icon && <span className="text-slate-600"><Icon name={item.icon} size={16}/></span>}
        <span className="flex-1 truncate">{item.label}</span>
        {item.children && <span className={`text-slate-400 transition-transform ${expanded ? "rotate-180" : ""}`}><Icon name="caret" size={14}/></span>}
      </button>
      {item.children && expanded && <div className="space-y-0.5 pt-0.5">{item.children.map((child) => renderItem(child, depth + 1))}</div>}
    </div>;
  };

  return <aside className={`fixed inset-y-0 left-0 z-30 flex flex-col border-r border-slate-200 bg-white transition-[width] duration-200 ${collapsed ? "w-16" : "w-[230px]"}`}>
    <div className={`flex h-[60px] shrink-0 items-center ${collapsed ? "justify-center" : "justify-between pl-7 pr-5"}`}>
      {!collapsed && <div className="flex items-center gap-1.5">
        <span className="text-[24px] font-bold italic leading-none text-blue-500">i2</span>
        <span><span className="block text-[17px] font-semibold leading-none text-slate-800">information2</span><span className="mt-0.5 block text-[8px] tracking-wide text-slate-400">Double Information Double Value</span></span>
      </div>}
      <button aria-label={collapsed ? "展开菜单" : "收起菜单"} onClick={onToggle} className={`text-slate-600 hover:text-blue-500 ${collapsed ? "rotate-180" : ""}`}><Icon name="fold" size={18}/></button>
    </div>
    <nav className="flex-1 space-y-1 overflow-y-auto py-2">
      {collapsed
        ? MENU.map((item) => <button key={item.key} title={item.label} onClick={() => { const target = firstPage(item); if (target) onNavigate(target); else onUnavailable(item.label); }}
            className={`mx-auto flex h-10 w-10 items-center justify-center rounded-lg ${containsPage(item) ? "bg-blue-50 text-blue-500" : "text-slate-600 hover:bg-slate-50 hover:text-blue-500"}`}><Icon name={item.icon ?? "grid"} size={17}/></button>)
        : MENU.map((item) => renderItem(item, 0))}
    </nav>
  </aside>;
}

function HeaderItem({ icon, label, onClick, iconClassName = "" }: { icon: string; label: string; onClick: () => void; iconClassName?: string }) {
  return <button onClick={onClick} className="flex items-center gap-1.5 hover:text-blue-500"><span className={iconClassName}><Icon name={icon} size={16}/></span>{label}</button>;
}

function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <section className={`rounded-xl bg-white p-[30px] ${className}`}>{children}</section>;
}

type EncryptionLocation = "source" | "destination";
type BackupKeyConfig = { kmsId: string; keyId: string; algorithm: string };

const KMS_KEY_CATALOG: Record<string, { id: string; type: string; description: string }[]> = {
  vault: [
    { id: "f802facf9f874690bd34df963ef65953", type: "SM4_128", description: "生产备份数据加密" },
    { id: "6c147a1e0ec84dc39a1d3bd43b0f67d2", type: "AES_256", description: "长期归档备份" },
    { id: "e391b5ad098c43b4823165bcb22a19cc", type: "AES_256", description: "财务系统备份" },
    { id: "a27d3c08b9e14f6a8d51c7e2f09b34d1", type: "AES_256", description: "核心数据库备份" },
    { id: "b53e8f19d6a24c709b63e8f1a5d46c02", type: "SM4_128", description: "ERP 系统备份" },
    { id: "c94f1e2a7b53d4819c72f5e6b8a03d17", type: "AES_128", description: "测试环境备份" },
    { id: "d105a3f48c64e592ad83g6f7c9b14e28", type: "AES_256", description: "人事档案备份" },
    { id: "e216b4g59d75f6a3be94h7g8dac25f39", type: "AES_256", description: "日志归档加密" },
    { id: "f327c5h6ae86g7b4cfa5i8h9ebd36g4a", type: "SM4_128", description: "灾备中心同步" },
    { id: "0a38d6i7bf97h8c5dgb6j9i0fce47h5b", type: "AES_256", description: "邮件系统备份" },
    { id: "1b49e7j8cg08i9d6ehc7kaj1gdf58i6c", type: "AES_128", description: "临时数据加密" },
    { id: "2c50f8k9dh19jae7fid8lbk2heg69j7d", type: "AES_256", description: "研发代码库备份" },
  ],
  thales: [
    { id: "7dc62f0ae3df43ef86d8c62a6819eb19", type: "AES_256", description: "生产备份数据加密" },
    { id: "2bd5ed96c5734d23b4db48a3b53a668f", type: "AES_256", description: "灾备数据加密" },
    { id: "3ec6fe1ad6845e34c5c6d5b4c64f77a0", type: "AES_256", description: "备份数据加密（副本）" },
    { id: "4fd7gf2be7956f45d6d7e6c5d75g88b1", type: "AES_128", description: "低频访问归档" },
    { id: "5ge8hg3cf8a67g56e7e8f7d6e86h99c2", type: "AES_256", description: "异地容灾备份" },
    { id: "6hf9ih4dg9b78h67f8f9g8e7f97ia0d3", type: "SM4_128", description: "国产化加密备份" },
  ],
  entrust: [
    { id: "7ab1c2d3e4f5a6b7c8d9e0f1a2b3c4d5", type: "AES_256", description: "灾备中心主密钥" },
    { id: "8bc2d3e4f5a6b7c8d9e0f1a2b3c4d5e6", type: "AES_256", description: "灾备中心备用密钥" },
    { id: "9cd3e4f5a6b7c8d9e0f1a2b3c4d5e6f7", type: "AES_128", description: "短周期临时备份" },
  ],
  fortanix: [
    { id: "1de2f3a4b5c6d7e8f9a0b1c2d3e4f5a6", type: "AES_256", description: "标准 KMIP 主密钥" },
    { id: "2ef3a4b5c6d7e8f9a0b1c2d3e4f5a6b7", type: "AES_256", description: "标准 KMIP 备密钥" },
    { id: "3fa4b5c6d7e8f9a0b1c2d3e4f5a6b7c8", type: "SM4_128", description: "国密算法备份" },
    { id: "40b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9", type: "AES_128", description: "轻量级数据加密" },
  ],
};

function Switch({ checked, onChange, label, disabled = false }: { checked: boolean; onChange: (checked: boolean) => void; label: string; disabled?: boolean }) {
  return <button type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled} onClick={() => onChange(!checked)} className={`relative h-5 w-10 rounded-full transition-colors disabled:cursor-not-allowed ${checked ? "bg-emerald-500" : "bg-slate-200"}`}>
    <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow-sm transition-[left] ${checked ? "left-[22px]" : "left-0.5"}`}/>
  </button>;
}

function BackupRulePage({ services, nodes, onToast }: { services: KmsService[]; nodes: Node[]; onToast: (message: string, tone?: ToastTone) => void }) {
  const sourceNodes = nodes.filter((node) => [2, 3].includes(node.id));
  const destinationNodes = nodes.filter((node) => [1, 5].includes(node.id));
  const [enabled, setEnabled] = useState(true);
  const [keySource, setKeySource] = useState<"local" | "kms">("local");
  const [location, setLocation] = useState<EncryptionLocation>("source");
  const [configs, setConfigs] = useState<Record<EncryptionLocation, BackupKeyConfig>>({
    source: { kmsId: "vault", keyId: "", algorithm: "AES-128" },
    destination: { kmsId: "vault", keyId: "", algorithm: "AES-128" },
  });
  const [loaded, setLoaded] = useState<Record<EncryptionLocation, boolean>>({ source: false, destination: false });
  const [keyPickerOpen, setKeyPickerOpen] = useState(false);

  const activeNodes = location === "source" ? sourceNodes : destinationNodes;
  const config = configs[location];
  // KMS 服务下拉展示所有已配置的 KMS，选定后不随加密位置切换而变化。
  const selectedService = services.find((service) => service.id === config.kmsId) ?? services[0];
  const keys = selectedService ? KMS_KEY_CATALOG[selectedService.id] ?? [
    { id: `${selectedService.id}-backup-key-01`, type: "AES_256", description: "备份数据加密" },
    { id: `${selectedService.id}-backup-key-02`, type: "AES_256", description: "灾备数据加密" },
  ] : [];
  const selectedKey = keys.find((key) => key.id === config.keyId);

  const updateConfig = (update: Partial<BackupKeyConfig>) =>
    setConfigs((current) => ({ ...current, [location]: { ...current[location], ...update } }));

  const fetchKeys = () => {
    if (!selectedService) return onToast("请先选择 KMS 服务", "warning");
    const offlineNodes = activeNodes.filter((node) => !node.online);
    if (offlineNodes.length) return onToast(`${offlineNodes.map((node) => node.name).join("、")} 离线，无法从 KMS 获取密钥列表`, "error");
    const locationLabel = location === "source" ? "源端" : "目的端";
    // 校验当前加密位置的节点是否都关联了选中的 KMS 且客户端证书有效
    const unboundNodes = activeNodes.filter((node) => !node.bindings.some((binding) => binding.kmsId === selectedService.id));
    if (unboundNodes.length) return onToast(`${locationLabel}节点 ${unboundNodes.map((node) => node.name).join("、")} 未关联 ${selectedService.name}，无法获取密钥列表，请先在节点管理中完成关联`, "error");
    const invalidCertNodes = activeNodes.filter((node) => {
      const binding = node.bindings.find((item) => item.kmsId === selectedService.id);
      return !binding || !isCertValid(binding);
    });
    if (invalidCertNodes.length) return onToast(`${locationLabel}节点 ${invalidCertNodes.map((node) => node.name).join("、")} 的 ${selectedService.name} 客户端证书无效或未配置，无法获取密钥列表`, "error");
    setLoaded((current) => ({ ...current, [location]: true }));
    updateConfig({ kmsId: selectedService.id });
    setKeyPickerOpen(true);
    onToast(`${activeNodes.length} 个${location === "source" ? "源端" : "目的端"}节点已验证 ${selectedService.name} 访问并获取 ${keys.length} 个可用密钥`, "info");
  };

  const next = () => {
    if (enabled && keySource === "kms" && (!loaded[location] || !config.keyId)) {
      return onToast(`请先通过${location === "source" ? "源端" : "目的端"}节点获取并选择 KMS 密钥`, "warning");
    }
    const summary = !enabled ? "未启用备份数据压缩加密"
      : keySource === "local" ? `${activeNodes.length} 个${location === "source" ? "源端" : "目的端"}节点分别使用本地生成密钥`
        : `${activeNodes.length} 个${location === "source" ? "源端" : "目的端"}节点使用 ${selectedService?.name} / ${config.keyId}`;
    onToast(`压缩加密配置已保存：${summary}`);
  };

  const steps = ["基本参数", "客户端&备份目标", "备份内容&参数", "备份计划", "高级设置", "确认&提交"];
  const tabs = ["通用参数", "压缩加密", "带宽控制"];

  return <Card className="min-h-[calc(100vh-148px)] overflow-hidden !p-0">
    <div className="grid grid-cols-6 bg-slate-50 px-3 py-3">
      {steps.map((step, index) => <div key={step} className={`relative flex items-center justify-center gap-2 py-2 text-[13px] ${index < 4 ? "text-emerald-600" : index === 4 ? "font-semibold text-slate-800" : "text-slate-400"}`}>
        <span className={`flex h-4 w-4 items-center justify-center rounded-full border ${index < 4 ? "border-emerald-500 text-emerald-600" : index === 4 ? "border-2 border-slate-800" : "border-slate-300"}`}>{index < 4 && <Icon name="check" size={10}/>}</span>
        {step}
        {index < steps.length - 1 && <span className="absolute right-0 text-xl font-light text-slate-300">›</span>}
      </div>)}
    </div>

    <div className="flex h-14 items-end gap-9 border-b border-slate-200 px-5">
      {tabs.map((tab) => <button key={tab} onClick={() => tab !== "压缩加密" && onToast(`「${tab}」不在本次 KMS 加密原型范围内`, "info")} className={`h-11 border-b-2 px-1 text-[13px] ${tab === "压缩加密" ? "border-blue-500 text-blue-500" : "border-transparent text-slate-700"}`}>{tab}</button>)}
    </div>

    <div className="max-w-[930px] px-24 py-6">
      <div className="space-y-5">
        <div className="flex items-center gap-5 text-[13px] text-slate-400"><span className="w-40 text-right">传输压缩</span><Switch checked={false} onChange={() => {}} label="传输压缩" disabled/></div>
        <div className="flex items-center gap-5 text-[13px] text-slate-400"><span className="w-40 text-right">传输加密</span><Switch checked={false} onChange={() => {}} label="传输加密" disabled/></div>
        <div className="flex items-center gap-5 text-[13px]"><span className="w-40 text-right text-slate-600">备份数据压缩加密</span><Switch checked={enabled} onChange={setEnabled} label="备份数据压缩加密"/></div>
      </div>

      {enabled && <div className="mt-7 space-y-5">
        <div className="flex items-start gap-5">
          <span className="w-40 shrink-0 pt-2 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>密钥来源</span>
          <div className="flex gap-8 py-2">
            <label className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="key-source" checked={keySource === "local"} onChange={() => setKeySource("local")}/>本地密钥</label>
            <label className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="key-source" checked={keySource === "kms"} onChange={() => setKeySource("kms")}/>第三方 KMS</label>
          </div>
        </div>

        {keySource === "local" ? <>
          <div className="flex items-center gap-5">
            <span className="w-40 text-right text-[13px] text-slate-600">压缩加密位置</span>
            <div className="flex gap-8">
              <label className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="local-location" checked={location === "source"} onChange={() => setLocation("source")}/>源端</label>
              <label className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="local-location" checked={location === "destination"} onChange={() => setLocation("destination")}/>目的端</label>
            </div>
          </div>
          <div className="flex items-center gap-5"><label className="w-40 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>并发线程数</label><input className="input max-w-[340px]" value="4" readOnly/></div>
          <div className="flex items-center gap-5"><label className="w-40 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>压缩等级</label><select className="input max-w-[340px]" defaultValue="最快"><option>最快</option><option>均衡</option><option>最高压缩率</option></select></div>
          <div className="flex items-center gap-5"><label className="w-40 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>加密算法</label><select className="input max-w-[340px]" value={config.algorithm} onChange={(e) => updateConfig({ algorithm: e.target.value })}><option>AES-128</option><option>AES-256</option></select></div>
        </> : <>
          <div className="flex items-start gap-5">
            <label className="w-40 shrink-0 pt-2 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>KMS 服务</label>
            <div className="w-full max-w-[560px]">
              <select className="input" value={selectedService?.id ?? ""} onChange={(e) => { updateConfig({ kmsId: e.target.value, keyId: "" }); setLoaded((current) => ({ ...current, [location]: false })); }}>
                {services.map((service) => <option key={service.id} value={service.id}>{service.name} · {endpoint(service)}</option>)}
              </select>
              <p className="help flex items-start gap-1.5 !text-amber-600"><span className="mt-px shrink-0"><Icon name="alert" size={12}/></span><span><b>注意：执行加密的所有节点必须已关联该 KMS，且客户端证书有效，否则无法从 KMS 获取密钥列表。</b>选定后切换加密位置，KMS 保持不变。</span></p>
            </div>
          </div>
          <div className="flex items-center gap-5">
            <span className="w-40 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>加密位置</span>
            <div className="flex gap-8">
              <label className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="kms-location" checked={location === "source"} onChange={() => setLocation("source")}/>源端</label>
              <label className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="kms-location" checked={location === "destination"} onChange={() => setLocation("destination")}/>目的端</label>
            </div>
          </div>
          <div className="flex items-start gap-5">
            <label className="w-40 shrink-0 pt-2 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>密钥</label>
            <div className="w-full max-w-[560px]">
              <div className="flex gap-2">
                <div className={`input flex flex-1 items-center truncate ${!config.keyId ? "text-slate-400" : ""}`}>
                  {config.keyId ? <span className="truncate font-mono text-[13px]">{config.keyId}</span> : "未选择密钥，请点击右侧按钮选择"}
                </div>
                <button disabled={!services.length} onClick={fetchKeys} className="secondary-btn h-auto px-4"><Icon name="key" size={14}/>选择密钥</button>
              </div>
              {selectedKey && <div className="mt-2 flex items-center gap-4 rounded bg-slate-50 px-3 py-2 text-[12px] text-slate-500"><span>客户主密钥ID：<b className="font-mono font-medium text-slate-700">{selectedKey.id}</b></span><span>密钥类型：{selectedKey.type}</span><span>密钥描述：{selectedKey.description}</span></div>}
            </div>
          </div>
          <div className="flex items-center gap-5"><label className="w-40 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>并发线程数</label><input className="input max-w-[340px]" value="4" readOnly/></div>
        </>}
      </div>}

      <div className="ml-[180px] mt-8 flex gap-3">
        <button onClick={() => onToast("已返回上一步", "info")} className="secondary-btn">上一步</button>
        <button onClick={next} className="primary-btn">下一步</button>
        <button onClick={() => onToast("已取消新建备份规则，本原型不会保存配置", "info")} className="secondary-btn">取消</button>
      </div>
    </div>

    {keyPickerOpen && selectedService && <KeyPickerModal
      service={selectedService}
      keys={keys}
      nodes={activeNodes}
      location={location}
      selectedKeyId={config.keyId}
      onClose={() => setKeyPickerOpen(false)}
      onSelect={(keyId) => {
        updateConfig({ keyId });
        setKeyPickerOpen(false);
        const key = keys.find((item) => item.id === keyId);
        onToast(`已选择密钥：${keyId}（${key?.type} · ${key?.description}）`);
      }}
    />}
  </Card>;
}

const KEY_PAGE_SIZE = 5;

function KeyPickerModal({ service, keys, nodes, location, selectedKeyId, onClose, onSelect }: {
  service: KmsService;
  keys: { id: string; type: string; description: string }[];
  nodes: Node[];
  location: EncryptionLocation;
  selectedKeyId: string;
  onClose: () => void;
  onSelect: (keyId: string) => void;
}) {
  const [picked, setPicked] = useState(selectedKeyId);
  const [page, setPage] = useState(1);
  const [keyword, setKeyword] = useState("");

  const filtered = keyword.trim() ? keys.filter((key) => key.id.toLowerCase().includes(keyword.trim().toLowerCase()) || key.description.includes(keyword.trim())) : keys;
  const totalPages = Math.max(1, Math.ceil(filtered.length / KEY_PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const pageKeys = filtered.slice((currentPage - 1) * KEY_PAGE_SIZE, currentPage * KEY_PAGE_SIZE);

  const search = (value: string) => { setKeyword(value); setPage(1); };

  return <Overlay onClose={onClose}>
    <div className="modal-card w-[720px]">
      <ModalHeader
        title="选择密钥"
        subtitle={`经${location === "source" ? "源端" : "目的端"}节点 ${nodes.map((node) => node.name).join("、")} 从 ${service.name}（${endpoint(service)}）获取的密钥列表`}
        onClose={onClose}
      />
      <div className="px-6 py-5">
        <div className="mb-4 flex items-center gap-2">
          <div className="relative flex-1">
            <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400"><Icon name="search" size={14}/></span>
            <input className="input pl-8" placeholder="搜索密钥 ID 或描述" value={keyword} onChange={(e) => search(e.target.value)}/>
          </div>
          <span className="shrink-0 text-[12px] text-slate-400">共 {filtered.length} 个密钥</span>
        </div>

        <div className="overflow-hidden rounded border border-slate-200">
          <div className="grid grid-cols-[1fr_110px_140px] bg-slate-50 px-4 py-2.5 text-[12px] font-medium text-slate-500">
            <span>客户主密钥 ID</span><span>密钥类型</span><span>密钥描述</span>
          </div>
          {pageKeys.length ? pageKeys.map((key) => <label key={key.id} className={`grid cursor-pointer grid-cols-[1fr_110px_140px] items-center border-t border-slate-200 px-4 py-3 text-[13px] transition-colors ${picked === key.id ? "bg-blue-50/60" : "hover:bg-slate-50"}`}>
            <span className="flex min-w-0 items-center gap-3">
              <input type="radio" name="kms-key" checked={picked === key.id} onChange={() => setPicked(key.id)} className="shrink-0"/>
              <span className="truncate font-mono text-[12px] text-slate-700">{key.id}</span>
            </span>
            <span className="text-[12px] text-slate-600">{key.type}</span>
            <span className="truncate text-[12px] text-slate-500">{key.description}</span>
          </label>) : <div className="border-t border-slate-200 py-10 text-center text-[13px] text-slate-400">未找到匹配的密钥</div>}
        </div>

        <div className="mt-4 flex items-center justify-between">
          <span className="text-[12px] text-slate-400">每页 {KEY_PAGE_SIZE} 条 · 第 {currentPage} / {totalPages} 页</span>
          <div className="flex items-center gap-1">
            <button disabled={currentPage === 1} onClick={() => setPage(currentPage - 1)} className="secondary-btn !h-7 !px-2 text-[12px] disabled:cursor-not-allowed disabled:opacity-40">上一页</button>
            {Array.from({ length: totalPages }, (_, i) => i + 1).map((p) => <button key={p} onClick={() => setPage(p)} className={`h-7 min-w-7 rounded px-1.5 text-[12px] ${p === currentPage ? "bg-blue-500 text-white" : "text-slate-600 hover:bg-slate-100"}`}>{p}</button>)}
            <button disabled={currentPage === totalPages} onClick={() => setPage(currentPage + 1)} className="secondary-btn !h-7 !px-2 text-[12px] disabled:cursor-not-allowed disabled:opacity-40">下一页</button>
          </div>
        </div>
      </div>
      <div className="flex justify-end gap-2 border-t border-slate-200 bg-slate-50/60 px-6 py-4">
        <button onClick={onClose} className="secondary-btn">取消</button>
        <button disabled={!picked} onClick={() => onSelect(picked)} className="primary-btn disabled:cursor-not-allowed disabled:bg-slate-300">确定</button>
      </div>
    </div>
  </Overlay>;
}

type BackupSetEncryption =
  | { mode: "local"; location: "源端" | "目的端"; algorithm: string }
  | { mode: "kms"; location: "源端" | "目的端"; kmsName: string; endpoint: string; keyId: string; keyType: string; keyDescription: string };

type RestoreBackupSet = {
  id: string;
  source: string;
  scene: string;
  instance: string;
  object: string;
  backupAt: string;
  expiresAt: string;
  status: string;
  files: number;
  directories: number;
  size: string;
  pool: string;
  rule: string;
  encryption: BackupSetEncryption;
};

const RESTORE_BACKUP_SETS: RestoreBackupSet[] = [
  {
    id: "oracledb_17958324_20261129",
    source: "oracle6684",
    scene: "标准备份",
    instance: "ORCL",
    object: "全库",
    backupAt: "2026-11-29 00:06:03",
    expiresAt: "2026-12-06 00:06:13",
    status: "正常",
    files: 1001,
    directories: 111,
    size: "97.66 MiB",
    pool: "dedupstor690",
    rule: "oracle6684",
    encryption: {
      mode: "kms",
      location: "源端",
      kmsName: "Vault Enterprise KMS",
      endpoint: "vault-kms.corp.local:5696",
      keyId: "f802facf9f874690bd34df963ef65953",
      keyType: "SM4_128",
      keyDescription: "生产备份数据加密",
    },
  },
  {
    id: "fileserver_bj_20261128",
    source: "fileserver-bj",
    scene: "文件备份",
    instance: "—",
    object: "/data",
    backupAt: "2026-11-28 22:30:18",
    expiresAt: "2026-12-28 22:30:18",
    status: "正常",
    files: 2864,
    directories: 358,
    size: "1.82 GiB",
    pool: "dedupstor690",
    rule: "fileserver-daily",
    encryption: { mode: "local", location: "目的端", algorithm: "AES-256" },
  },
];

function RestoreTaskPage({ onToast }: { onToast: (message: string, tone?: ToastTone) => void }) {
  const [selectedId, setSelectedId] = useState(RESTORE_BACKUP_SETS[0].id);
  const [encryptionExpanded, setEncryptionExpanded] = useState(false);
  const [step, setStep] = useState<"basic" | "content" | "params">("basic");
  const [decryptEnabled, setDecryptEnabled] = useState(true);
  const [decryptKmsId, setDecryptKmsId] = useState(() => {
    const initial = RESTORE_BACKUP_SETS[0].encryption;
    if (initial.mode !== "kms") return "";
    return RESTORE_KMS_SERVICES.find((service) => service.name === initial.kmsName)?.id ?? "";
  });
  const [basicForm, setBasicForm] = useState({ name: "", type: "文件", source: "标准备份", restoreType: "普通恢复", launch: "手动启动", priority: "90000", timeout: "0" });
  const selected = RESTORE_BACKUP_SETS.find((item) => item.id === selectedId) ?? RESTORE_BACKUP_SETS[0];
  const encryption = selected.encryption;
  const isKmsEncrypted = encryption.mode === "kms";
  const kmsEndpoint = (id: string) => {
    const service = RESTORE_KMS_SERVICES.find((item) => item.id === id);
    return service ? `${service.name} · ${service.endpoint}` : "";
  };
  const steps = ["基本参数", "备份集&恢复内容", "恢复目标", "参数配置", "确认&提交"];

  const selectBackupSet = (id: string) => {
    setSelectedId(id);
    setEncryptionExpanded(false);
    if (id === selectedId) return;
    const nextEncryption = RESTORE_BACKUP_SETS.find((item) => item.id === id)?.encryption;
    // 下拉框 value 使用 KMS id，需按备份集记录的 KMS 名称反查匹配项
    const matched = nextEncryption?.mode === "kms" ? RESTORE_KMS_SERVICES.find((service) => service.name === nextEncryption.kmsName) : undefined;
    setDecryptKmsId(matched?.id ?? "");
  };

  const next = () => {
    if (step === "basic") {
      if (!basicForm.name.trim()) return onToast("请输入规则名称", "warning");
      if (!basicForm.priority.trim()) return onToast("请输入优先级", "warning");
      const timeout = Number(basicForm.timeout);
      if (!basicForm.timeout.trim() || timeout < 0 || timeout > 168) return onToast("超时阈值范围为 0 ~ 168 小时", "warning");
      setStep("content");
      return;
    }
    if (step === "content") {
      setStep("params");
      return;
    }
    if (decryptEnabled && !decryptKmsId) {
      return onToast("请选择用于数据解密的 KMS 服务", "warning");
    }
    const summary = decryptEnabled
      ? `已启用备份数据解密：密钥来源 第三方 KMS / ${kmsEndpoint(decryptKmsId)}`
      : "未启用备份数据解密，恢复的数据将保持加密状态";
    onToast(`参数配置已保存：${summary}`);
  };

  const stepBar = (active: number) => <div className="grid grid-cols-5 bg-slate-50 px-3 py-3">
    {steps.map((item, index) => <div key={item} className={`relative flex items-center justify-center gap-2 py-2 text-[13px] ${index < active ? "text-emerald-600" : index === active ? "font-semibold text-slate-800" : "text-slate-400"}`}>
      <span className={`flex h-4 w-4 items-center justify-center rounded-full border ${index < active ? "border-emerald-500 text-emerald-600" : index === active ? "border-2 border-slate-800" : "border-slate-300"}`}>{index < active && <Icon name="check" size={10}/>}</span>
      {item}
      {index < steps.length - 1 && <span className="absolute right-0 text-xl font-light text-slate-300">›</span>}
    </div>)}
  </div>;

  const updateBasic = (key: keyof typeof basicForm, value: string) => setBasicForm((current) => ({ ...current, [key]: value }));

  if (step === "basic") return <Card className="min-h-[calc(100vh-148px)] overflow-hidden !p-0">
    {stepBar(0)}
    <div className="max-w-[930px] px-24 py-6">
      <div className="space-y-5">
        <div className="flex items-center gap-5"><label className="w-40 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>规则名称</label><input className="input max-w-[340px]" value={basicForm.name} onChange={(e) => updateBasic("name", e.target.value)} placeholder="请输入规则名称"/></div>
        <div className="flex items-center gap-5"><label className="w-40 text-right text-[13px] text-slate-600">规则类型</label><select className="input max-w-[340px]" value={basicForm.type} onChange={(e) => updateBasic("type", e.target.value)}><option>文件</option><option>数据库</option><option>虚拟化</option></select></div>
        <div className="flex items-center gap-5"><span className="w-40 text-right text-[13px] text-slate-600">备份集来源</span><div className="flex gap-8">{["标准备份", "合成备份"].map((item) => <label key={item} className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="basic-source" checked={basicForm.source === item} onChange={() => updateBasic("source", item)}/>{item}</label>)}</div></div>
        <div className="flex items-center gap-5"><span className="w-40 text-right text-[13px] text-slate-600">恢复类型</span><div className="flex gap-8">{["普通恢复", "瞬时恢复"].map((item) => <label key={item} className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="basic-restore" checked={basicForm.restoreType === item} onChange={() => updateBasic("restoreType", item)}/>{item}</label>)}</div></div>
        <div className="flex items-center gap-5"><span className="w-40 text-right text-[13px] text-slate-600">启动方式</span><div className="flex gap-8">{["手动启动", "立即启动", "预约启动"].map((item) => <label key={item} className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="basic-launch" checked={basicForm.launch === item} onChange={() => updateBasic("launch", item)}/>{item}</label>)}</div></div>
        <div className="flex items-center gap-5"><label className="w-40 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>优先级</label><input className="input max-w-[340px]" inputMode="numeric" value={basicForm.priority} onChange={(e) => updateBasic("priority", e.target.value.replace(/\D/g, ""))}/></div>
        <div className="flex items-center gap-5"><label className="w-40 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>超时阈值</label><div className="flex max-w-[340px] flex-1 items-center gap-2"><input className="input flex-1" inputMode="numeric" value={basicForm.timeout} onChange={(e) => updateBasic("timeout", e.target.value.replace(/\D/g, ""))}/><span className="shrink-0 text-[12px] text-slate-400">小时(0 ~ 168)</span></div></div>
      </div>

      <div className="ml-[180px] mt-8 flex gap-3">
        <button onClick={() => onToast("已是第一步", "info")} className="secondary-btn">上一步</button>
        <button onClick={next} className="primary-btn">下一步</button>
        <button onClick={() => onToast("已取消新建恢复任务，本原型不会保存配置", "info")} className="secondary-btn">取消</button>
      </div>
    </div>
  </Card>;

  if (step === "params") return <Card className="min-h-[calc(100vh-148px)] overflow-hidden !p-0">
    {stepBar(3)}

    <div className="flex h-14 items-end gap-9 border-b border-slate-200 px-5">
      {["通用参数", "镜像设置", "压缩加密", "带宽控制"].map((tab) => <button key={tab} onClick={() => tab !== "压缩加密" && onToast(`「${tab}」不在本次 KMS 解密原型范围内`, "info")} className={`h-11 border-b-2 px-1 text-[13px] ${tab === "压缩加密" ? "border-blue-500 text-blue-500" : "border-transparent text-slate-700"}`}>{tab}</button>)}
    </div>

    <div className="max-w-[930px] px-24 py-6">
      <div className="space-y-5">
        <div className="flex items-center gap-5 text-[13px] text-slate-400"><span className="w-40 text-right">传输压缩</span><Switch checked={false} onChange={() => {}} label="传输压缩" disabled/></div>
        <div className="flex items-center gap-5 text-[13px] text-slate-400"><span className="w-40 text-right">传输加密</span><Switch checked={false} onChange={() => {}} label="传输加密" disabled/></div>
        <div className="flex items-center gap-5 text-[13px]"><span className="w-40 text-right text-slate-600">备份数据解密</span><Switch checked={decryptEnabled} onChange={setDecryptEnabled} label="备份数据解密"/></div>
      </div>

      {decryptEnabled && <div className="mt-7 space-y-5">
        <div className="flex items-start gap-5">
          <span className="w-40 shrink-0 pt-2 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>密钥来源</span>
          <div className="flex gap-8 py-2">
            <label className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="decrypt-key-source" checked readOnly/>第三方 KMS</label>
          </div>
        </div>

        <div className="flex items-start gap-5">
          <label className="w-40 shrink-0 pt-2 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>KMS 服务</label>
          <div className="w-full max-w-[560px]">
            <select className="input" value={decryptKmsId} onChange={(e) => setDecryptKmsId(e.target.value)}>
              <option value="">请选择 KMS 服务</option>
              {RESTORE_KMS_SERVICES.map((service) => <option key={service.id} value={service.id}>{service.name} · {service.endpoint}</option>)}
            </select>
            <p className="help flex items-start gap-1.5 !text-amber-600"><span className="mt-px shrink-0"><Icon name="alert" size={12}/></span><span><b>注意：恢复执行节点必须已关联该 KMS，且客户端证书有效，并具备备份时所用客户主密钥的使用权限，否则无法解密数据。</b></span></p>
          </div>
        </div>

        {isKmsEncrypted && <div className="flex items-start gap-5">
          <span className="w-40 shrink-0 pt-2 text-right text-[13px] text-slate-600">备份加密信息</span>
          <div className="grid w-full max-w-[560px] grid-cols-2 gap-x-8 gap-y-3 rounded border border-blue-100 bg-blue-50/40 p-4 text-[12px]">
            <RestoreConfigItem label="客户主密钥ID" value={encryption.keyId} mono/>
            <RestoreConfigItem label="密钥类型" value={encryption.keyType}/>
            <RestoreConfigItem label="备份时 KMS" value={encryption.kmsName}/>
            <RestoreConfigItem label="加密位置" value={encryption.location}/>
          </div>
        </div>}
      </div>}

      <div className="ml-[180px] mt-8 flex gap-3">
        <button onClick={() => setStep("content")} className="secondary-btn">上一步</button>
        <button onClick={next} className="primary-btn">下一步</button>
        <button onClick={() => onToast("已取消新建恢复任务，本原型不会保存配置", "info")} className="secondary-btn">取消</button>
      </div>
    </div>
  </Card>;

  return <Card className="min-h-[calc(100vh-148px)] overflow-hidden !p-0">
    {stepBar(1)}

    <div className="px-5 py-5">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-[14px] font-semibold text-slate-800">选择备份集</h2>
        <button onClick={() => onToast("备份集列表已刷新")} className="table-action"><Icon name="refresh" size={14}/>刷新备份集</button>
      </div>
      <div className="overflow-x-auto border border-slate-200">
        <table className="data-table min-w-[1320px]">
          <thead><tr><th className="w-10"></th><th>备份集ID</th><th>备份源</th><th>备份场景</th><th>实例名</th><th>对象</th><th>备份时间</th><th>过期时间</th><th>状态</th><th>文件数量</th><th>目录数量</th><th>备份大小</th><th>存储池</th><th>备份规则</th></tr></thead>
          <tbody>
            {RESTORE_BACKUP_SETS.map((item) => <tr key={item.id} onClick={() => selectBackupSet(item.id)} className={`cursor-pointer ${selected.id === item.id ? "current" : ""}`}>
              <td><input type="radio" name="restore-backup-set" checked={selected.id === item.id} onChange={() => selectBackupSet(item.id)} aria-label={`选择备份集 ${item.id}`}/></td>
              <td><button onClick={() => selectBackupSet(item.id)} className="table-action">{item.id}</button></td>
              <td>{item.source}</td><td>{item.scene}</td><td>{item.instance}</td><td>{item.object}</td>
              <td>{item.backupAt}</td><td>{item.expiresAt}</td>
              <td><span className="inline-flex items-center gap-1.5 text-emerald-600"><i className="h-1.5 w-1.5 rounded-full bg-emerald-500"/>{item.status}</span></td>
              <td>{item.files}</td><td>{item.directories}</td><td>{item.size}</td><td>{item.pool}</td><td>{item.rule}</td>
            </tr>)}
          </tbody>
        </table>
      </div>

      <section className={`mt-4 rounded-lg border ${encryption.mode === "kms" ? "border-blue-200 bg-blue-50/40" : "border-emerald-100 bg-emerald-50/40"}`}>
        <div className="flex min-h-14 items-center justify-between gap-4 px-4 py-3">
          <div className="flex min-w-0 items-center gap-3">
            <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-white ${encryption.mode === "kms" ? "text-blue-500" : "text-emerald-600"}`}><Icon name="shield" size={17}/></span>
            <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1 text-[13px]">
              <h3 className="font-semibold text-slate-800">备份数据已加密</h3>
              <span className="text-slate-500">密钥来源：<b className="font-medium text-slate-700">{encryption.mode === "kms" ? "第三方 KMS" : "本地密钥"}</b></span>
              <span className="text-slate-500">加密位置：<b className="font-medium text-slate-700">{encryption.location}</b></span>
            </div>
          </div>
          <button aria-expanded={encryptionExpanded} onClick={() => setEncryptionExpanded(!encryptionExpanded)} className="flex shrink-0 items-center gap-1 text-[13px] text-blue-500 hover:text-blue-400">{encryptionExpanded ? "收起详情" : "展开详情"}<span className={`transition-transform ${encryptionExpanded ? "-rotate-90" : "rotate-90"}`}><Icon name="chevron" size={13}/></span></button>
        </div>

        {encryptionExpanded && <div className="border-t border-slate-200/80 px-4 pb-4 pt-3">
          {encryption.mode === "kms" ? <div className="grid grid-cols-3 gap-x-8 gap-y-3 rounded border border-blue-100 bg-white p-4 text-[12px]">
            <RestoreConfigItem label="密钥来源" value="第三方 KMS"/>
            <RestoreConfigItem label="加密位置" value={encryption.location}/>
            <RestoreConfigItem label="KMS 服务" value={encryption.kmsName}/>
            <RestoreConfigItem label="访问地址" value={encryption.endpoint} mono/>
            <RestoreConfigItem label="客户主密钥ID" value={encryption.keyId} mono/>
            <RestoreConfigItem label="密钥类型" value={encryption.keyType}/>
            <RestoreConfigItem label="密钥描述" value={encryption.keyDescription}/>
          </div> : <div className="grid grid-cols-3 gap-x-8 gap-y-3 rounded border border-emerald-100 bg-white p-4 text-[12px]">
            <RestoreConfigItem label="密钥来源" value="本地密钥"/>
            <RestoreConfigItem label="加密位置" value={encryption.location}/>
            <RestoreConfigItem label="加密算法" value={encryption.algorithm}/>
          </div>}
          <div className={`mt-3 rounded border px-3 py-2 text-[12px] leading-relaxed ${encryption.mode === "kms" ? "border-amber-100 bg-amber-50 text-amber-700" : "border-slate-200 bg-white text-slate-500"}`}>
            {encryption.mode === "kms"
              ? "恢复执行节点必须能访问该 KMS，并具备有效客户端证书及此客户主密钥的使用权限。密钥材料不会保存在备份集或控制台中。"
              : "备份集仅保存本地加密配置元数据，不在页面展示密钥材料；恢复时将按原本地密钥保护机制读取密钥。"}
          </div>
        </div>}
      </section>

      <div className="mt-5 space-y-4 text-[13px]">
        <div className="flex items-center gap-5"><span className="w-32 text-right text-slate-500">恢复模式</span><label className="flex items-center gap-2"><input type="radio" checked readOnly/>恢复备份时间点的文件</label><label className="flex items-center gap-2 text-slate-400"><input type="radio" readOnly/>恢复当前备份链的文件</label></div>
        <div className="flex items-center gap-5"><span className="w-32 text-right text-slate-500">备份链选择策略</span><label className="flex items-center gap-2 text-blue-500"><input type="radio" checked readOnly/>策略1：主副本 → 非主副本</label><label className="flex items-center gap-2 text-slate-400"><input type="radio" readOnly/>策略2：同存储单元</label></div>
        <div className="ml-[148px] flex gap-2"><button onClick={() => onToast("已打开备份链详情", "info")} className="primary-btn">查看备份链</button><button onClick={() => onToast("备份介质验证通过")} className="primary-btn">验证备份介质</button></div>
      </div>

      <div className="mt-4 grid grid-cols-[1fr_auto_1.15fr] gap-2">
        <div className="h-40 rounded border border-slate-200 p-4 text-[13px]"><label className="flex items-center gap-2 text-slate-500"><input type="checkbox"/>全选</label><div className="mt-3 flex items-center gap-2 text-slate-600"><Icon name="caret" size={12}/><input type="checkbox"/><Icon name="refresh" size={13}/><span>/</span></div></div>
        <button onClick={() => onToast("已添加所选恢复目录", "info")} className="primary-btn self-center">添加 &gt;</button>
        <div className="space-y-3">
          <RestoreFileBox title="要恢复的目录和文件"/>
          <RestoreFileBox title="不要恢复的目录和文件"/>
        </div>
      </div>

      <div className="mt-6 flex gap-3 pl-16">
        <button onClick={() => setStep("basic")} className="secondary-btn">上一步</button>
        <button onClick={next} className="primary-btn">下一步</button>
        <button onClick={() => onToast("已取消新建恢复任务，本原型不会保存配置", "info")} className="secondary-btn">取消</button>
      </div>
    </div>
  </Card>;
}

const RESTORE_KMS_SERVICES = [
  { id: "vault", name: "Vault Enterprise KMS", endpoint: "vault-kms.corp.local:5696" },
  { id: "thales", name: "Thales CipherTrust", endpoint: "ciphertrust.corp.local:5696" },
  { id: "entrust", name: "Entrust KeyControl", endpoint: "keycontrol-dr.corp.local:5696" },
  { id: "fortanix", name: "Fortanix DSM KMS", endpoint: "fortanix-kms.corp.local:5696" },
];

function RestoreDrillPage({ onToast }: { onToast: (message: string, tone?: ToastTone) => void }) {
  const [decryptEnabled, setDecryptEnabled] = useState(true);
  const [decryptKmsId, setDecryptKmsId] = useState("");
  const steps = ["基本参数", "演练策略", "恢复目标", "高级设置", "确认&提交"];
  const tabs = ["通用参数", "压缩加密", "带宽控制"];

  const next = () => {
    if (decryptEnabled && !decryptKmsId) return onToast("请选择用于数据解密的 KMS 服务", "warning");
    const service = RESTORE_KMS_SERVICES.find((item) => item.id === decryptKmsId);
    onToast(decryptEnabled
      ? `高级设置已保存：已启用备份数据解密（第三方 KMS / ${service ? `${service.name} · ${service.endpoint}` : ""}）`
      : "高级设置已保存：未启用备份数据解密");
  };

  return <Card className="min-h-[calc(100vh-148px)] overflow-hidden !p-0">
    <div className="grid grid-cols-5 bg-slate-50 px-3 py-3">
      {steps.map((step, index) => <div key={step} className={`relative flex items-center justify-center gap-2 py-2 text-[13px] ${index < 3 ? "text-emerald-600" : index === 3 ? "font-semibold text-slate-800" : "text-slate-400"}`}>
        <span className={`flex h-4 w-4 items-center justify-center rounded-full border ${index < 3 ? "border-emerald-500 text-emerald-600" : index === 3 ? "border-2 border-slate-800" : "border-slate-300"}`}>{index < 3 && <Icon name="check" size={10}/>}</span>
        {step}
        {index < steps.length - 1 && <span className="absolute right-0 text-xl font-light text-slate-300">›</span>}
      </div>)}
    </div>

    <div className="flex h-14 items-end gap-9 border-b border-slate-200 px-5">
      {tabs.map((tab) => <button key={tab} onClick={() => tab !== "压缩加密" && onToast(`「${tab}」不在本次 KMS 解密原型范围内`, "info")} className={`h-11 border-b-2 px-1 text-[13px] ${tab === "压缩加密" ? "border-blue-500 text-blue-500" : "border-transparent text-slate-700"}`}>{tab}</button>)}
    </div>

    <div className="max-w-[930px] px-24 py-6">
      <div className="space-y-5">
        <div className="flex items-center gap-5 text-[13px] text-slate-400"><span className="w-40 text-right">传输压缩</span><Switch checked={false} onChange={() => {}} label="传输压缩" disabled/></div>
        <div className="flex items-center gap-5 text-[13px] text-slate-400"><span className="w-40 text-right">传输加密</span><Switch checked={false} onChange={() => {}} label="传输加密" disabled/></div>
        <div className="flex items-center gap-5 text-[13px]"><span className="w-40 text-right text-slate-600">备份数据解密</span><Switch checked={decryptEnabled} onChange={setDecryptEnabled} label="备份数据解密"/></div>
      </div>

      {decryptEnabled && <div className="mt-7 space-y-5">
        <div className="flex items-start gap-5">
          <span className="w-40 shrink-0 pt-2 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>密钥来源</span>
          <div className="flex gap-8 py-2">
            <label className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="radio" name="drill-key-source" checked readOnly/>第三方 KMS</label>
          </div>
        </div>

        <div className="flex items-start gap-5">
          <label className="w-40 shrink-0 pt-2 text-right text-[13px] text-slate-600"><b className="mr-1 text-red-500">*</b>KMS 服务</label>
          <div className="w-full max-w-[560px]">
            <select className="input" value={decryptKmsId} onChange={(e) => setDecryptKmsId(e.target.value)}>
              <option value="">请选择 KMS 服务</option>
              {RESTORE_KMS_SERVICES.map((service) => <option key={service.id} value={service.id}>{service.name} · {service.endpoint}</option>)}
            </select>
            <p className="help flex items-start gap-1.5 !text-amber-600"><span className="mt-px shrink-0"><Icon name="alert" size={12}/></span><span><b>注意：演练恢复节点必须已关联备份时所用的 KMS，且客户端证书有效，并具备原客户主密钥的使用权限，否则无法解密数据进行演练。</b></span></p>
          </div>
        </div>
      </div>}

      <div className="ml-[180px] mt-8 flex gap-3">
        <button onClick={() => onToast("已返回上一步", "info")} className="secondary-btn">上一步</button>
        <button onClick={next} className="primary-btn">下一步</button>
        <button onClick={() => onToast("已取消新建恢复演练，本原型不会保存配置", "info")} className="secondary-btn">取消</button>
      </div>
    </div>
  </Card>;
}

function RestoreConfigItem({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return <div><span className="block text-slate-400">{label}</span><span className={`mt-1 block font-medium text-slate-700 ${mono ? "font-mono" : ""}`}>{value}</span></div>;
}

function RestoreFileBox({ title }: { title: string }) {
  return <div><div className="mb-1.5 text-[12px] text-slate-500">{title}</div><div className="flex h-[58px] items-center justify-center rounded border border-slate-200 text-[12px] text-slate-400">暂无数据</div></div>;
}

function SearchBox({ label, value, onChange, onSearch, placeholder = "请输入关键字" }: { label: string; value: string; onChange: (value: string) => void; onSearch: () => void; placeholder?: string }) {
  return <div className="flex h-8 overflow-hidden rounded border border-slate-200 text-[13px] focus-within:border-blue-500">
    <span className="flex items-center border-r border-slate-200 bg-slate-50 px-5 text-slate-500">{label}</span>
    <input aria-label={`按${label}搜索`} value={value} onChange={(e) => onChange(e.target.value)} onKeyDown={(e) => e.key === "Enter" && onSearch()} className="w-[160px] px-3 text-slate-700 outline-none placeholder:text-slate-300" placeholder={placeholder}/>
  </div>;
}

function IconButton({ icon, label, onClick, active }: { icon: string; label: string; onClick: () => void; active?: boolean }) {
  return <button aria-label={label} title={label} onClick={onClick} className={`flex h-8 w-12 items-center justify-center rounded border ${active ? "border-blue-300 bg-blue-50 text-blue-500" : "border-slate-200 bg-white text-slate-500 hover:border-blue-200 hover:text-blue-500"}`}><Icon name={icon} size={14}/></button>;
}

function Checkbox({ checked, indeterminate, onChange, label }: { checked: boolean; indeterminate?: boolean; onChange: (checked: boolean) => void; label: string }) {
  return <input type="checkbox" aria-label={label} checked={checked} ref={(el) => { if (el) el.indeterminate = Boolean(indeterminate) && !checked; }} onChange={(e) => onChange(e.target.checked)} onClick={(e) => e.stopPropagation()}/>;
}

type SortState<K extends string> = { key: K; dir: 1 | -1 } | null;

function SortHeader<K extends string>({ label, sortKey, sort, onSort }: { label: string; sortKey: K; sort: SortState<K>; onSort: (key: K) => void }) {
  const dir = sort?.key === sortKey ? sort.dir : 0;
  return <th aria-sort={dir === 1 ? "ascending" : dir === -1 ? "descending" : "none"}>
    <button onClick={() => onSort(sortKey)} className="inline-flex items-center gap-1 font-semibold">
      {label}
      <span className="flex flex-col leading-none">
        <svg width="8" height="5" viewBox="0 0 8 5" className={dir === 1 ? "text-blue-500" : "text-slate-300"}><path d="M4 0 8 5H0Z" fill="currentColor"/></svg>
        <svg width="8" height="5" viewBox="0 0 8 5" className={`mt-0.5 ${dir === -1 ? "text-blue-500" : "text-slate-300"}`}><path d="M4 5 0 0h8Z" fill="currentColor"/></svg>
      </span>
    </button>
  </th>;
}

function nextSort<K extends string>(current: SortState<K>, key: K): SortState<K> {
  if (current?.key !== key) return { key, dir: 1 };
  return current.dir === 1 ? { key, dir: -1 } : null;
}

function Pagination({ total, page, pageSize, onPage, onPageSize }: { total: number; page: number; pageSize: number; onPage: (page: number) => void; onPageSize: (size: number) => void }) {
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const [jump, setJump] = useState(String(page));
  useEffect(() => setJump(String(page)), [page]);
  const go = (value: string | number) => {
    const target = Math.min(pageCount, Math.max(1, Math.floor(Number(value)) || 1));
    onPage(target);
    setJump(String(target));
  };
  return <div className="mt-6 flex items-center justify-end gap-3 text-[13px] text-slate-500">
    <span>共 {total} 条</span>
    <select aria-label="每页条数" value={pageSize} onChange={(e) => onPageSize(Number(e.target.value))} className="control w-[128px]">{[10, 20, 50].map((size) => <option key={size} value={size}>{size}条/页</option>)}</select>
    <button aria-label="上一页" disabled={page <= 1} onClick={() => go(page - 1)} className="page-btn"><span className="rotate-180"><Icon name="chevron" size={13}/></span></button>
    {Array.from({ length: pageCount }, (_, index) => index + 1).map((number) => <button key={number} aria-current={number === page ? "page" : undefined} onClick={() => go(number)} className={`page-btn ${number === page ? "active" : ""}`}>{number}</button>)}
    <button aria-label="下一页" disabled={page >= pageCount} onClick={() => go(page + 1)} className="page-btn"><Icon name="chevron" size={13}/></button>
    <span className="ml-2">前往</span>
    <input aria-label="跳转页码" value={jump} onChange={(e) => setJump(e.target.value.replace(/\D/g, ""))} onKeyDown={(e) => e.key === "Enter" && go(jump)} onBlur={() => go(jump)} className="control w-14 text-center"/>
    <span>页</span>
  </div>;
}

function EmptyRow({ colSpan, text }: { colSpan: number; text: string }) {
  return <tr><td colSpan={colSpan} className="!h-[120px] text-center text-slate-400">{text}</td></tr>;
}

function NodeKmsDrawer({ node, services, mode, kmsId, onModeChange, onSelectKms, onClose, onAssociate, onCsr, onImport, onUnbind, onTest, onExportCertificate }: {
  node: Node;
  services: KmsService[];
  mode: "manage" | "associate";
  kmsId?: string;
  onModeChange: (mode: "manage" | "associate") => void;
  onSelectKms: (kmsId: string) => void;
  onClose: () => void;
  onAssociate: (kmsId: string) => void;
  onCsr: (kmsId: string) => void;
  onImport: (kmsId: string) => void;
  onUnbind: (kmsId: string) => void;
  onTest: (kmsId: string) => void;
  onExportCertificate: (service: KmsService) => void;
}) {
  const [associateId, setAssociateId] = useState("");
  const effectiveMode = node.bindings.length ? mode : "associate";
  const binding = node.bindings.find((item) => item.kmsId === kmsId) ?? node.bindings[0];
  const service = binding ? services.find((item) => item.id === binding.kmsId) : undefined;
  const available = services.filter((item) => !node.bindings.some((b) => b.kmsId === item.id));
  const chosenId = available.some((item) => item.id === associateId) ? associateId : available[0]?.id ?? "";
  const writeTip = node.online ? undefined : OFFLINE_TIP;

  return <>
    <div className="fixed inset-0 z-40 bg-slate-950/25" onClick={onClose}/>
    <aside className="fixed inset-y-0 right-0 z-50 flex w-[620px] flex-col bg-white shadow-2xl">
      <ModalHeader title="KMS 证书" subtitle={`${node.name} · ${node.ip} · 管理证书或关联新的 KMS`} onClose={onClose}/>
      {!node.online && <div className="flex items-center gap-2 border-b border-amber-100 bg-amber-50 px-6 py-2.5 text-[12px] text-amber-700"><Icon name="alert" size={14}/>节点离线，无法生成 CSR 或导入证书，可查看证书信息与管理关联。</div>}
      <div className="flex min-h-0 flex-1">
        <div className="w-[220px] shrink-0 overflow-y-auto border-r border-slate-200 bg-slate-50/70 p-4">
          <div className="mb-3 text-[12px] font-semibold uppercase tracking-wider text-slate-400">已关联 KMS ({node.bindings.length})</div>
          <div className="space-y-2">
            {node.bindings.map((item) => {
              const itemService = services.find((s) => s.id === item.kmsId);
              const status = bindingStatus(item);
              const days = item.cert ? daysLeft(item.cert) : undefined;
              return <button key={item.kmsId} onClick={() => onSelectKms(item.kmsId)} className={`w-full rounded-lg border p-3 text-left ${effectiveMode === "manage" && binding?.kmsId === item.kmsId ? "border-blue-300 bg-white shadow-sm ring-2 ring-blue-50" : "border-transparent hover:bg-white"}`}>
                <div className="flex items-start justify-between gap-2"><span className="text-[12px] font-semibold leading-snug text-slate-700">{itemService?.name ?? item.kmsId}</span></div>
                <div className="mt-2 flex items-center justify-between"><span className={`inline-flex items-center gap-1 text-[12px] font-medium ${statusTone[status].text}`}><span className={`h-1.5 w-1.5 rounded-full ${statusTone[status].dot}`}/>{status}</span>{days !== undefined && days > 0 && <span className="text-[11px] text-slate-400">{days} 天</span>}</div>
              </button>;
            })}
            {!node.bindings.length && <div className="rounded-lg border border-dashed border-slate-300 p-4 text-center text-[12px] text-slate-500">尚未关联 KMS</div>}
          </div>
          <button onClick={() => onModeChange("associate")} className={`mt-3 flex w-full items-center justify-center gap-1 rounded-lg border border-dashed py-2.5 text-[12px] font-medium ${effectiveMode === "associate" ? "border-blue-300 bg-blue-50 text-blue-600" : "border-slate-300 text-slate-500 hover:border-blue-300 hover:text-blue-600"}`}>＋ 关联 KMS</button>
        </div>

        {effectiveMode === "associate" ? <div className="flex flex-1 flex-col overflow-y-auto p-5">
          {node.bindings.length > 0 && <button onClick={() => onModeChange("manage")} className="mb-4 inline-flex items-center gap-1 self-start text-[12px] font-medium text-slate-500 hover:text-blue-600">← 返回证书管理</button>}
          <div><h3 className="text-sm font-semibold text-slate-800">关联 KMS</h3></div>
          <div className="mt-3 space-y-3">
            {services.map((item) => {
              const associated = node.bindings.some((b) => b.kmsId === item.id);
              return <label key={item.id} className={`flex items-start gap-3 rounded-xl border p-4 ${associated ? "cursor-not-allowed border-slate-100 bg-slate-50/80 opacity-65" : chosenId === item.id ? "cursor-pointer border-blue-400 bg-blue-50/40 ring-2 ring-blue-100" : "cursor-pointer border-slate-200 hover:border-blue-300 hover:bg-blue-50/30"}`}>
                <input type="radio" name="kms-association" className="mt-1" disabled={associated} checked={!associated && chosenId === item.id} onChange={() => setAssociateId(item.id)}/>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center justify-between gap-2"><b className="truncate text-[13px] font-semibold text-slate-700">{item.name}</b><span className={`shrink-0 rounded-full px-2 py-1 text-[11px] font-medium ${associated ? "bg-slate-200 text-slate-500" : "bg-emerald-50 text-emerald-600"}`}>{associated ? "已关联" : "可关联"}</span></span>
                  <span className="mt-1 block text-[12px] text-slate-400">KMIP · {endpoint(item)}</span>
                </span>
              </label>;
            })}
          </div>
          <div className="mt-auto flex justify-end gap-2 pt-5"><button onClick={() => node.bindings.length ? onModeChange("manage") : onClose()} className="secondary-btn">取消</button><button disabled={!chosenId} onClick={() => onAssociate(chosenId)} className="primary-btn disabled:cursor-not-allowed disabled:bg-slate-300">确认关联</button></div>
        </div> : binding && service ? <BindingPanel node={node} service={service} binding={binding}/> : null}
      </div>
      {effectiveMode === "manage" && binding && service && <div className="flex items-center justify-between border-t border-slate-200 p-4">
        <button onClick={() => onUnbind(binding.kmsId)} className="text-[12px] font-medium text-red-500 hover:text-red-700">解除关联</button>
        <div className="flex gap-2">
          {bindingStatus(binding) === "未配置" && <>
            <button disabled={!node.online} title={writeTip} onClick={() => onImport(binding.kmsId)} className="secondary-btn disabled:cursor-not-allowed disabled:text-slate-300">直接导入证书</button>
            <button disabled={!node.online} title={writeTip} onClick={() => onCsr(binding.kmsId)} className="primary-btn disabled:cursor-not-allowed disabled:bg-slate-300">生成 CSR</button>
          </>}
          {bindingStatus(binding) === "待签发" && <>
            <button disabled={!node.online} title={writeTip} onClick={() => onCsr(binding.kmsId)} className="secondary-btn disabled:cursor-not-allowed disabled:text-slate-300">重新导出 CSR</button>
            <button disabled={!node.online} title={writeTip} onClick={() => onImport(binding.kmsId)} className="primary-btn disabled:cursor-not-allowed disabled:bg-slate-300">导入客户端证书</button>
          </>}
          {binding.cert && <>
            <button disabled={!node.online} title={writeTip} onClick={() => onTest(binding.kmsId)} className="secondary-btn">节点连接测试</button>
            <button onClick={() => onExportCertificate(service)} className="secondary-btn"><Icon name="download" size={15}/>导出客户端证书</button>
            {binding.csrPending
              ? <button disabled={!node.online} title={writeTip} onClick={() => onImport(binding.kmsId)} className="primary-btn disabled:cursor-not-allowed disabled:bg-slate-300">导入客户端证书</button>
              : bindingStatus(binding) === "即将过期"
                ? <>
                  <button disabled={!node.online} title={writeTip} onClick={() => onCsr(binding.kmsId)} className="secondary-btn disabled:cursor-not-allowed disabled:text-slate-300">重新生成 CSR</button>
                  <button disabled={!node.online} title={writeTip} onClick={() => onImport(binding.kmsId)} className="primary-btn disabled:cursor-not-allowed disabled:bg-slate-300">导入客户端证书</button>
                </>
                : <button disabled={!node.online} title={writeTip} onClick={() => onCsr(binding.kmsId)} className="primary-btn disabled:cursor-not-allowed disabled:bg-slate-300">重新生成 CSR</button>}
          </>}
        </div>
      </div>}
    </aside>
  </>;
}

function BindingPanel({ node, service, binding }: { node: Node; service: KmsService; binding: Binding }) {
  const status = bindingStatus(binding);
  const cert = binding.cert;
  const days = cert ? daysLeft(cert) : undefined;
  const progress = cert ? Math.min(100, Math.max(0, ((Date.now() - cert.notBefore) / (cert.notAfter - cert.notBefore)) * 100)) : 0;
  const connected = isConnected(node, binding);

  return <div className="flex-1 overflow-y-auto p-5">
    <div className="mb-4 flex items-start justify-between gap-3">
      <div className="min-w-0"><h3 className="text-sm font-semibold text-slate-800">{service.name}</h3><p className="mt-1 truncate text-[12px] text-slate-400">KMIP · {endpoint(service)}</p></div>
      <span className={`shrink-0 rounded-full px-2 py-1 text-[12px] font-medium ${connected ? "bg-emerald-50 text-emerald-600" : "bg-slate-100 text-slate-500"}`}>{connected ? "节点连接正常" : !node.online ? "节点离线" : binding.lastCheck?.ok === false ? "节点连接异常" : "未检测"}</span>
    </div>
    <div className={`rounded-xl p-4 ${statusTone[status].panel}`}>
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2"><span className={`flex h-8 w-8 items-center justify-center rounded-full bg-white ${statusTone[status].text}`}><Icon name="shield" size={17}/></span><div><p className="text-[13px] font-semibold">{status}</p><p className="mt-0.5 text-[12px] opacity-70">{days === undefined ? (status === "待签发" ? "CSR 已生成，等待导入 CA 签发证书" : "尚未生成私钥与 CSR") : days > 0 ? `剩余 ${days} 天` : `已过期 ${Math.abs(days)} 天`}</p></div></div>
        {cert && <span className="text-right text-[12px] opacity-70">{formatDate(cert.notAfter)}<br/>{days !== undefined && days > 0 ? "过期" : "已过期"}</span>}
      </div>
      {cert && <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-white/70"><div className={`h-full rounded-full ${statusTone[status].dot}`} style={{ width: `${progress}%` }}/></div>}
    </div>

    {cert && binding.csrPending && <div className="mt-4 rounded-lg border border-blue-100 bg-blue-50 px-3.5 py-2.5 text-[12px] leading-relaxed text-blue-800">新 CSR 已生成（{binding.pendingAlgorithm}）。请人工提交至 CA 或 KMS 完成签发，再返回此处导入新证书；导入前当前证书仍保持正常运行。</div>}

    {cert ? <>
      <DetailSection title="证书身份"><DetailRow label="Common Name (CN)" value={node.name}/><DetailRow label="SAN" value={<div className="flex flex-wrap justify-end gap-1"><span className="tag">IP: {node.ip}</span><span className="tag">DNS: {node.fqdn}</span></div>}/></DetailSection>
      <DetailSection title="颁发与技术参数">
        <DetailRow label="CA 名称" value={service.ca}/>
        <DetailRow label="序列号" value={<CopyValue value={cert.serial}/>}/>
        <DetailRow label="密钥算法" value={cert.algorithm}/>
        <DetailRow label="SHA-256 指纹" value={<CopyValue value={cert.fingerprint} display={`${cert.fingerprint.slice(0, 17)}…`}/>}/>
        <DetailRow label="生效时间" value={formatDate(cert.notBefore)}/>
        <DetailRow label="过期时间" value={formatDate(cert.notAfter)}/>
      </DetailSection>
    </> : <div className="mt-5 rounded-xl border border-dashed border-slate-200 p-5 text-center">
      <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-full bg-blue-50 text-blue-600"><Icon name="key"/></div>
      <p className="mt-3 text-[13px] font-medium text-slate-700">{status === "待签发" ? `CSR 已生成（${binding.pendingAlgorithm}），等待签发` : "尚未配置客户端证书"}</p>
    </div>}
  </div>;
}

type NodeSortKey = "name" | "hostname" | "owner";

function NodesPage({ nodes, selected, onSelectedChange, onOpenKms, onCsr, onToast }: {
  nodes: Node[];
  selected: number[];
  onSelectedChange: (ids: number[]) => void;
  onOpenKms: (nodeId: number) => void;
  onCsr: (nodeIds: number[]) => void;
  onToast: (message: string, tone?: ToastTone) => void;
}) {
  const [query, setQuery] = useState("");
  const [keyword, setKeyword] = useState("");
  const [filterOpen, setFilterOpen] = useState(false);
  const [typeFilter, setTypeFilter] = useState("全部");
  const [statusFilter, setStatusFilter] = useState("全部");
  const [sort, setSort] = useState<SortState<NodeSortKey>>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [currentId, setCurrentId] = useState<number | undefined>(nodes[0]?.id);
  const [moreOpen, setMoreOpen] = useState(false);

  const filtered = useMemo(() => {
    const value = keyword.trim().toLowerCase();
    const list = nodes.filter((node) =>
      (!value || [node.name, node.hostname, node.ip].some((field) => field.toLowerCase().includes(value))) &&
      (typeFilter === "全部" || node.type === typeFilter) &&
      (statusFilter === "全部" || nodeStatus(node) === statusFilter));
    return sort ? [...list].sort((a, b) => a[sort.key].localeCompare(b[sort.key]) * sort.dir) : list;
  }, [nodes, keyword, typeFilter, statusFilter, sort]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, pageCount);
  const rows = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const pageSelected = rows.filter((node) => selected.includes(node.id)).length;
  const filtersActive = typeFilter !== "全部" || statusFilter !== "全部";

  const search = () => { setKeyword(query); setPage(1); };
  const reset = () => { setQuery(""); setKeyword(""); setTypeFilter("全部"); setStatusFilter("全部"); setSort(null); setPage(1); };
  const toggleRow = (id: number) => onSelectedChange(selected.includes(id) ? selected.filter((item) => item !== id) : [...selected, id]);
  const togglePage = (checked: boolean) => {
    const ids = rows.map((node) => node.id);
    onSelectedChange(checked ? [...new Set([...selected, ...ids])] : selected.filter((id) => !ids.includes(id)));
  };
  return <Card>
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
      <div className="flex items-center gap-3">
        <button onClick={() => onToast("请在目标主机安装节点包，Agent 启动后将自动注册到控制台", "info")} className="primary-btn">新建</button>
        <button onClick={() => onToast("节点列表已刷新")} className="primary-btn">刷新</button>
        <button disabled={!selected.length} onClick={() => onToast(`已删除 ${selected.length} 个节点（原型不实际删除）`, "info")} className="primary-btn disabled:cursor-not-allowed disabled:opacity-50">删除</button>
        <div className="relative">
          <button aria-haspopup="menu" aria-expanded={moreOpen} onClick={() => setMoreOpen(!moreOpen)} className="primary-btn">更多<Icon name="caret" size={13}/></button>
          {moreOpen && <>
            <div className="fixed inset-0 z-10" onClick={() => setMoreOpen(false)}/>
            <div role="menu" className="dropdown-menu">
              <button role="menuitem" disabled={!selected.length} onClick={() => { onCsr(selected); setMoreOpen(false); }} className="dropdown-item">生成 CSR</button>
            </div>
          </>}
        </div>
        {selected.length > 0 && <span className="text-[13px] text-slate-500">已选择 <b className="text-blue-500">{selected.length}</b> 项</span>}
      </div>
      <div className="flex items-center gap-3">
        <SearchBox label="名称" value={query} onChange={setQuery} onSearch={search} placeholder="名称、主机名或 IP"/>
        <IconButton icon="search" label="搜索" onClick={search}/>
        <IconButton icon="refresh" label="重置" onClick={reset}/>
        <IconButton icon="filter" label="筛选" active={filterOpen || filtersActive} onClick={() => setFilterOpen(!filterOpen)}/>
      </div>
    </div>

    {filterOpen && <div className="mb-4 flex flex-wrap items-center gap-6 rounded border border-slate-200 bg-slate-50 px-4 py-3 text-[13px] text-slate-600">
      <label className="flex items-center gap-2">节点角色<select value={typeFilter} onChange={(e) => { setTypeFilter(e.target.value); setPage(1); }} className="control w-[140px]"><option>全部</option><option>备份服务器</option><option>客户端</option></select></label>
      <label className="flex items-center gap-2">KMS 证书状态<select value={statusFilter} onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }} className="control w-[140px]"><option>全部</option><option>未关联</option><option>未配置</option><option>待签发</option><option>已生效</option><option>即将过期</option><option>已过期</option></select></label>
      {filtersActive && <button onClick={() => { setTypeFilter("全部"); setStatusFilter("全部"); }} className="table-action">清空筛选</button>}
    </div>}

    <div className="overflow-x-auto border border-slate-200">
      <table className="data-table">
        <thead><tr>
          <th className="w-12 text-center"><Checkbox label="全选当前页" checked={rows.length > 0 && pageSelected === rows.length} indeterminate={pageSelected > 0} onChange={togglePage}/></th>
          <SortHeader label="名称" sortKey="name" sort={sort} onSort={(key) => setSort(nextSort(sort, key))}/>
          <th>节点角色</th>
          <th>状态</th>
          <SortHeader label="主机名" sortKey="hostname" sort={sort} onSort={(key) => setSort(nextSort(sort, key))}/>
          <th>节点地址</th>
          <th>操作系统</th>
          <th>软件版本</th>
          <th>业务组</th>
          <SortHeader label="所有者" sortKey="owner" sort={sort} onSort={(key) => setSort(nextSort(sort, key))}/>
          <th>操作</th>
        </tr></thead>
        <tbody>
          {rows.map((node) => <tr key={node.id} onClick={() => setCurrentId(node.id)} className={currentId === node.id ? "current" : ""}>
            <td className="text-center"><Checkbox label={`选择 ${node.name}`} checked={selected.includes(node.id)} onChange={() => toggleRow(node.id)}/></td>
            <td><span title={node.name} className="block max-w-[130px] truncate">{node.name}</span></td>
            <td><span title={node.type} className="inline-flex items-center gap-1 text-blue-500"><Icon name={node.type === "备份服务器" ? "server" : "monitor"} size={16}/><span className="text-[12px]">{node.type === "备份服务器" ? "服务器" : "客户端"}</span></span></td>
            <td><span className={`inline-flex items-center gap-1.5 ${node.online ? "text-blue-500" : "text-slate-400"}`}><i className={`h-2 w-2 rounded-full ${node.online ? "bg-blue-400 ring-2 ring-blue-100" : "bg-slate-300"}`}/>{node.online ? "在线" : "离线"}</span></td>
            <td><span title={node.hostname} className="block max-w-[120px] truncate">{node.hostname}</span></td>
            <td><span className="inline-block rounded border border-blue-100 bg-blue-50 px-2.5 text-[12px] leading-[22px] text-blue-500">数据地址:{node.ip}</span></td>
            <td><span title={node.os} className="block max-w-[170px] truncate">{node.os}</span></td>
            <td>{node.version}</td>
            <td>{node.group}</td>
            <td>{node.owner}</td>
            <td onClick={(e) => e.stopPropagation()}><div className="flex gap-3">
              <button onClick={() => onOpenKms(node.id)} className="table-action">KMS 证书</button>
              <button onClick={() => onToast(`${node.name} 节点信息已刷新`)} className="table-action">刷新</button>
            </div></td>
          </tr>)}
          {!rows.length && <EmptyRow colSpan={11} text="暂无符合条件的节点"/>}
        </tbody>
      </table>
    </div>
    <Pagination total={filtered.length} page={currentPage} pageSize={pageSize} onPage={setPage} onPageSize={(size) => { setPageSize(size); setPage(1); }}/>
  </Card>;
}

function KmsManagementPage({ services, nodes, activeId, onSelect, onCreate, onEdit, onDelete, onTestBinding, onAssociate, onCsr, onImport, onUnbind, onToast }: {
  services: KmsService[];
  nodes: Node[];
  activeId?: string;
  onSelect: (id: string) => void;
  onCreate: () => void;
  onEdit: (id: string) => void;
  onDelete: (service: KmsService) => void;
  onTestBinding: (nodeId: number, kmsId: string) => void;
  onAssociate: (id: string) => void;
  onCsr: (nodeId: number, kmsId: string) => void;
  onImport: (nodeId: number, kmsId: string) => void;
  onUnbind: (nodeId: number, kmsId: string) => void;
  onToast: (message: string, tone?: ToastTone) => void;
}) {
  const [query, setQuery] = useState("");
  const [keyword, setKeyword] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [nodePage, setNodePage] = useState(1);
  const [nodePageSize, setNodePageSize] = useState(10);
  const [nodeDrawerOpen, setNodeDrawerOpen] = useState(false);

  const bindingsOf = (id: string) => nodes.flatMap((node) => node.bindings.filter((binding) => binding.kmsId === id).map((binding) => ({ node, binding })));
  const value = keyword.trim().toLowerCase();
  const list = services.filter((service) => !value || [service.name, service.host].some((field) => field.toLowerCase().includes(value)));
  const pageCount = Math.max(1, Math.ceil(list.length / pageSize));
  const currentPage = Math.min(page, pageCount);
  const rows = list.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  const active = services.find((service) => service.id === activeId);
  const related = active ? bindingsOf(active.id) : [];
  const unboundCount = active ? nodes.length - related.length : 0;
  const nodePageCount = Math.max(1, Math.ceil(related.length / nodePageSize));
  const currentNodePage = Math.min(nodePage, nodePageCount);
  const nodeRows = related.slice((currentNodePage - 1) * nodePageSize, currentNodePage * nodePageSize);

  const select = (id: string, openDrawer = true) => { onSelect(id); setNodePage(1); setNodeDrawerOpen(openDrawer); };
  const search = () => { setKeyword(query); setPage(1); };

  return <div className="space-y-3">
    <Card>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <button onClick={onCreate} className="primary-btn">新建</button>
          <button onClick={() => onToast("KMS 列表已刷新")} className="primary-btn">刷新</button>
          <button disabled={!active} onClick={() => active && onDelete(active)} className="warning-btn">删除</button>
        </div>
        <div className="flex items-center gap-3">
          <SearchBox label="名称" value={query} onChange={setQuery} onSearch={search} placeholder="名称或地址"/>
          <IconButton icon="search" label="搜索" onClick={search}/>
          <IconButton icon="refresh" label="重置" onClick={() => { setQuery(""); setKeyword(""); setPage(1); }}/>
        </div>
      </div>

      <div className="overflow-x-auto border border-slate-200">
        <table className="data-table">
          <thead><tr><th>名称</th><th>类型</th><th>访问地址</th><th>引用数</th><th>备注</th><th>所有者</th><th>操作</th></tr></thead>
          <tbody>
            {rows.map((service) => {
              const items = bindingsOf(service.id);
              return <tr key={service.id} onClick={() => select(service.id)} className={`cursor-pointer ${active?.id === service.id ? "current" : ""}`}>
                <td><span className="inline-flex items-center gap-2"><span className="max-w-[180px] truncate" title={service.name}>{service.name}</span></span></td>
                <td>KMIP</td>
                <td className="font-mono text-[12px]">{endpoint(service)}</td>
                <td>{items.length}</td>
                <td><span title={service.note} className="block max-w-[160px] truncate text-slate-600">{service.note || "—"}</span></td>
                <td>{service.owner}</td>
                <td onClick={(e) => e.stopPropagation()}><div className="flex gap-3">
                  <button onClick={() => onEdit(service.id)} className="table-action">修改</button>
                  <button onClick={() => onDelete(service)} className="table-action-danger">删除</button>
                  <button onClick={() => { select(service.id, false); onAssociate(service.id); }} disabled={items.length >= nodes.length} title={items.length >= nodes.length ? "所有节点均已关联此 KMS" : undefined} className="table-action">关联节点</button>
                  <button onClick={() => select(service.id)} className="table-action">节点证书</button>
                </div></td>
              </tr>;
            })}
            {!rows.length && <EmptyRow colSpan={7} text={services.length ? "暂无符合条件的 KMS" : "尚未添加 KMS，点击“新建”注册 KMIP 密钥管理服务"}/>}
          </tbody>
        </table>
      </div>
      <Pagination total={list.length} page={currentPage} pageSize={pageSize} onPage={setPage} onPageSize={(size) => { setPageSize(size); setPage(1); }}/>
    </Card>

    {active && nodeDrawerOpen && <>
      <div className="fixed inset-0 z-40 bg-slate-950/25" onClick={() => setNodeDrawerOpen(false)}/>
      <section role="dialog" aria-modal="true" aria-label="关联节点与证书" className="bottom-drawer fixed inset-x-0 bottom-0 z-50 flex max-h-[78vh] min-h-[420px] flex-col rounded-t-2xl bg-white shadow-[0_-8px_32px_rgba(0,0,0,.16)]">
        <div className="flex shrink-0 items-start justify-between border-b border-slate-200 px-7 py-4">
          <div>
            <h2 className="text-[16px] font-semibold text-slate-800">关联节点与证书</h2>
            <p className="mt-1 text-[12px] text-slate-500">当前 KMS：<b className="font-medium text-blue-500">{active.name}</b> · CA 根证书：{active.ca} · 连接由各关联节点发起</p>
          </div>
          <div className="flex items-center gap-3">
            <button disabled={!unboundCount} title={unboundCount ? undefined : "所有节点均已关联此 KMS"} onClick={() => onAssociate(active.id)} className="primary-btn">关联节点</button>
            <button aria-label="关闭关联节点与证书" onClick={() => setNodeDrawerOpen(false)} className="rounded p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"><Icon name="close" size={19}/></button>
          </div>
        </div>
        <div className="min-h-0 flex-1 overflow-auto px-7 py-5">
          <div className="overflow-x-auto border border-slate-200">
            <table className="data-table">
              <thead><tr><th>节点名称</th><th>节点地址</th><th>节点状态</th><th>客户端证书</th><th>密钥算法</th><th>到期时间</th><th>操作</th></tr></thead>
              <tbody>
                {nodeRows.map(({ node, binding }) => {
                  const status = bindingStatus(binding);
                  const tip = node.online ? undefined : OFFLINE_TIP;
                  const action = status === "未配置" ? { label: "生成 CSR", run: () => onCsr(node.id, active.id) }
                    : { label: "导入客户端证书", run: () => onImport(node.id, active.id) };
                  return <tr key={node.id}>
                    <td>{node.name}</td>
                    <td><span className="inline-block rounded border border-blue-100 bg-blue-50 px-2.5 text-[12px] leading-[22px] text-blue-500">数据地址:{node.ip}</span></td>
                    <td><span className={`inline-flex items-center gap-1.5 ${node.online ? "text-blue-500" : "text-slate-400"}`}><i className={`h-2 w-2 rounded-full ${node.online ? "bg-blue-400 ring-2 ring-blue-100" : "bg-slate-300"}`}/>{node.online ? "在线" : "离线"}</span></td>
                    <td><StatusBadge status={status} binding={binding}/></td>
                    <td>{binding.cert?.algorithm ?? binding.pendingAlgorithm ?? "—"}</td>
                    <td>{binding.cert ? formatDate(binding.cert.notAfter) : "—"}</td>
                    <td><div className="flex gap-3">
                      <button disabled={!node.online} title={tip} onClick={action.run} className="table-action">{action.label}</button>
                      <button disabled={!node.online || !binding.cert} title={!node.online ? OFFLINE_TIP : !binding.cert ? "尚未导入客户端证书" : "由节点发起连接测试"} onClick={() => onTestBinding(node.id, active.id)} className="table-action">连接测试</button>
                      <button onClick={() => onUnbind(node.id, active.id)} className="table-action-danger">解除关联</button>
                    </div></td>
                  </tr>;
                })}
                {!related.length && <EmptyRow colSpan={7} text="尚未关联节点，关联后可为各节点生成并管理客户端证书"/>}
              </tbody>
            </table>
          </div>
          {related.length > 0 && <Pagination total={related.length} page={currentNodePage} pageSize={nodePageSize} onPage={setNodePage} onPageSize={(size) => { setNodePageSize(size); setNodePage(1); }}/>}
        </div>
      </section>
    </>}
  </div>;
}

function CsrModal({ targets, services, initialKmsId, onClose, onSubmit }: {
  targets: Node[];
  services: KmsService[];
  initialKmsId?: string;
  onClose: () => void;
  onSubmit: (nodeIds: number[], kmsId: string, algorithm: string) => void;
}) {
  const single = targets.length === 1 ? targets[0] : undefined;
  // A single node can only request certificates for KMS it is associated with.
  const options = single ? services.filter((service) => single.bindings.some((binding) => binding.kmsId === service.id)) : services;
  const [kmsId, setKmsId] = useState(() => (initialKmsId && options.some((s) => s.id === initialKmsId) ? initialKmsId : options[0]?.id) ?? "");
  const [algorithm, setAlgorithm] = useState(KEY_ALGORITHMS[0]);
  const [cn, setCn] = useState(single?.name ?? "");
  const [cnMap, setCnMap] = useState<Record<number, string>>({});
  const [sans, setSans] = useState<string[]>(single ? [single.ip, single.fqdn] : []);
  const [sanInput, setSanInput] = useState("");
  const [advanced, setAdvanced] = useState(false);
  const [dn, setDn] = useState({ o: "", ou: "", c: "CN", st: "", l: "" });
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  const eligible = targets.filter((node) => node.online && node.bindings.some((binding) => binding.kmsId === kmsId));
  const regenerating = eligible.some((node) => { const binding = node.bindings.find((b) => b.kmsId === kmsId); return binding ? hasLocalKey(binding) : false; });

  const addSan = () => {
    const value = sanInput.trim();
    if (!value) return;
    if (/\s/.test(value)) return setError("SAN 不能包含空格");
    if (!sans.includes(value)) setSans([...sans, value]);
    setSanInput("");
    setError("");
  };

  const submit = () => {
    if (!kmsId) return setError("请选择目标 KMS");
    if (single && !cn.trim()) return setError("请填写通用名称 (CN)");
    if (!single) {
      const missing = eligible.filter((node) => !(cnMap[node.id] ?? "").trim());
      if (missing.length) return setError(`请为以下节点填写通用名称 (CN)：${missing.map((node) => node.name).join("、")}`);
    }
    if (dn.c && !/^[A-Z]{2}$/.test(dn.c)) return setError("国家/地区代码需为 2 位大写字母");
    if (!eligible.length) return setError("没有可生成 CSR 的节点：所选节点均离线或未关联此 KMS");
    setError("");
    setSubmitting(true);
    timer.current = window.setTimeout(() => onSubmit(eligible.map((node) => node.id), kmsId, algorithm), 900);
  };

  return <Overlay onClose={submitting ? () => {} : onClose}>
    <div className="modal-card w-[560px]">
      <ModalHeader title={single ? "生成并导出 CSR" : "批量生成并导出 CSR"} subtitle="创建节点客户端证书签名请求" onClose={onClose} disabled={submitting}/>
      <div className="max-h-[70vh] overflow-y-auto px-6 py-5">
        {single && <div className="info-alert"><span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-blue-100 text-[12px] font-bold text-blue-700">i</span><p>私钥将在目标节点本地安全生成并加密存储，不会离开节点。下载的 CSR 文件请提交至您的企业 CA 或第三方 KMS 签发 SSL 证书。</p></div>}
        {regenerating && <div className="warning-alert">重新生成 CSR 将覆盖当前未绑定的临时私钥；已生效的旧证书在导入新证书前仍保持正常运行，不会中断当前加密备份任务。</div>}
        {error && <ErrorAlert message={error}/>}
        <div className="form-grid mt-5">
          <Field label="目标节点"><div className="readonly-box"><span className="font-medium">{single ? single.name : `已选择 ${targets.length} 个节点`}</span><span className="text-slate-400">{single ? single.ip : `将为 ${eligible.length} 个节点分别生成并打包为 .zip`}</span></div>
          </Field>
          <Field label="目标 KMS" required>
            <select className="input" value={kmsId} onChange={(e) => setKmsId(e.target.value)}>{options.map((item) => <option key={item.id} value={item.id}>{item.name} · {endpoint(item)}</option>)}</select>
          </Field>
          <Field label="密钥算法与长度" required><select className="input" value={algorithm} onChange={(e) => setAlgorithm(e.target.value)}>{KEY_ALGORITHMS.map((item, index) => <option key={item} value={item}>{item}{index === 0 ? "（推荐）" : item === "SM2" ? "（国密）" : ""}</option>)}</select></Field>
          <Field label="通用名称 Common Name (CN)" required>
            {single ? <input className="input" value={cn} onChange={(e) => setCn(e.target.value)}/> : <div className="space-y-2">
              {targets.map((node) => { const eligibleNode = node.online && node.bindings.some((binding) => binding.kmsId === kmsId); return <div key={node.id} className="flex items-center gap-2">
                <span className={`flex w-[150px] shrink-0 items-center gap-1.5 text-[12px] ${eligibleNode ? "text-slate-700" : "text-slate-400"}`} title={node.name}><span className={`h-1.5 w-1.5 shrink-0 rounded-full ${eligibleNode ? "bg-emerald-500" : "bg-slate-300"}`}/><span className="truncate font-medium">{node.name}</span></span>
                <input className="input flex-1" disabled={!eligibleNode} placeholder={eligibleNode ? "请输入该节点的 CN 名称" : node.online ? "未关联此 KMS，跳过" : "节点离线，跳过"} value={cnMap[node.id] ?? ""} onChange={(e) => { setCnMap((current) => ({ ...current, [node.id]: e.target.value })); setError(""); }}/>
              </div>; })}
            </div>}
            {single && <p className="help">部分第三方 KMS 会校验客户端证书 CN 与注册客户端标识的一致性。</p>}
          </Field>
          <Field label="主题备用名称 SAN">
            {single ? <div className="input flex min-h-10 flex-wrap items-center gap-1.5 py-1.5">
              {sans.map((san) => <span key={san} className="tag">{san}<button type="button" aria-label={`移除 ${san}`} onClick={() => setSans(sans.filter((item) => item !== san))} className="ml-0.5 text-slate-400 hover:text-slate-700">×</button></span>)}
              <input value={sanInput} onChange={(e) => setSanInput(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addSan(); } else if (e.key === "Backspace" && !sanInput && sans.length) setSans(sans.slice(0, -1)); }} onBlur={addSan} className="min-w-24 flex-1 outline-none" placeholder="输入 IP 或域名后按回车"/>
            </div> : <div className="readonly-box text-slate-500">自动使用各节点管理地址和主机名</div>}
          </Field>
        </div>
        <button onClick={() => setAdvanced(!advanced)} className="mt-5 flex w-full items-center justify-between border-t border-slate-100 pt-4 text-[13px] font-medium text-slate-700"><span>高级选项 · 主体可分辨名称 DN</span><span className={`transition ${advanced ? "rotate-90" : ""}`}><Icon name="chevron" size={14}/></span></button>
        {advanced && <div className="mt-4 grid grid-cols-2 gap-3">
          <Field label="组织 (O)"><input className="input" value={dn.o} onChange={(e) => setDn({ ...dn, o: e.target.value })} placeholder="例如：Example Corp"/></Field>
          <Field label="部门 (OU)"><input className="input" value={dn.ou} onChange={(e) => setDn({ ...dn, ou: e.target.value })} placeholder="例如：IT Infrastructure"/></Field>
          <Field label="国家/地区代码 (C)"><input className="input" value={dn.c} maxLength={2} onChange={(e) => setDn({ ...dn, c: e.target.value.toUpperCase().replace(/[^A-Z]/g, "") })}/></Field>
          <Field label="省/自治区 (ST)"><input className="input" value={dn.st} onChange={(e) => setDn({ ...dn, st: e.target.value })} placeholder="例如：Beijing"/></Field>
          <Field label="城市 (L)"><input className="input" value={dn.l} onChange={(e) => setDn({ ...dn, l: e.target.value })} placeholder="例如：Beijing"/></Field>
        </div>}
      </div>
      <ModalFooter onCancel={onClose} primary={submitting ? "正在节点本地生成密钥..." : "生成并下载 CSR"} icon="download" onPrimary={submit} busy={submitting}/>
    </div>
  </Overlay>;
}

function ImportModal({ node, service, binding, onClose, onSubmit }: { node: Node; service: KmsService; binding: Binding; onClose: () => void; onSubmit: () => void }) {
  // Without a local CSR key, the certificate cannot be paired unless an external private key is supplied.
  const needsKey = !hasLocalKey(binding);
  const [tab, setTab] = useState<"file" | "pem">("file");
  const [certFile, setCertFile] = useState("");
  const [certPem, setCertPem] = useState("");
  const [reuseCa, setReuseCa] = useState(true);
  const [caFile, setCaFile] = useState("");
  const [advanced, setAdvanced] = useState(needsKey);
  const [keyFile, setKeyFile] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [error, setError] = useState("");
  const [step, setStep] = useState(-1);
  const submitRef = useRef(onSubmit);
  submitRef.current = onSubmit;

  useEffect(() => {
    if (step < 0) return;
    const timer = window.setTimeout(() => step >= VALIDATION_STEPS.length - 1 ? submitRef.current() : setStep(step + 1), 450);
    return () => window.clearTimeout(timer);
  }, [step]);

  const validating = step >= 0;
  const submit = () => {
    const hasCert = tab === "file" ? Boolean(certFile) : /-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/.test(certPem.trim());
    if (!hasCert) return setError(tab === "file" ? "请上传节点客户端证书" : "PEM 格式无效：请粘贴包含 BEGIN/END CERTIFICATE 的完整证书内容");
    if (!reuseCa && !caFile) return setError("请上传 CA 根证书/中间证书链，或复用目标 KMS 已注册的 CA 根证书");
    if (needsKey && !keyFile) { setAdvanced(true); return setError("该 KMS 绑定尚未在节点本地生成私钥，直接导入证书时必须同时导入外部私钥"); }
    setError("");
    setStep(0);
  };

  return <Overlay onClose={validating ? () => {} : onClose}>
    <div className="modal-card w-[580px]">
      <ModalHeader title="导入 CA 签发 SSL 证书" subtitle="校验并绑定节点客户端证书" onClose={onClose} disabled={validating}/>
      <div className="max-h-[72vh] overflow-y-auto px-6 py-5">
        {error && <ErrorAlert message={error} className="mb-4 mt-0"/>}
        {needsKey && <div className="warning-alert mb-4 mt-0">该节点尚未为 {service.name} 生成本地私钥，直接导入证书需同时提供外部私钥。</div>}
        <Field label="目标节点"><div className="readonly-box"><span className="font-medium">{node.name}</span><span className="text-slate-400">{node.ip}</span></div></Field>
        <div className="mt-4"><Field label="目标 KMS 绑定"><div className="readonly-box"><span><span className="block font-medium">{service.name}</span><span className="mt-0.5 block text-[12px] text-slate-400">KMIP</span></span><span className="font-mono text-[12px] text-slate-400">{endpoint(service)}</span></div><p className="help">证书将仅绑定到此 KMS，系统会校验对应的本地私钥和客户端身份。</p></Field></div>
        <div className="mt-5 flex rounded-lg bg-slate-100 p-1"><button onClick={() => setTab("file")} className={`tab-btn ${tab === "file" ? "active" : ""}`}>文件上传</button><button onClick={() => setTab("pem")} className={`tab-btn ${tab === "pem" ? "active" : ""}`}>粘贴 PEM 文本</button></div>
        <div className="form-grid mt-5">
          <Field label="节点客户端证书" required>
            {tab === "file" ? <FileDrop text="点击或拖拽上传客户端证书" hint=".crt、.pem、.cer、.der，单文件不超过 1MB" accept=".crt,.pem,.cer,.der" fileName={certFile} onFile={(name) => { setCertFile(name); setError(""); }} onError={setError}/> : <textarea value={certPem} onChange={(e) => setCertPem(e.target.value)} className="input h-28 resize-none font-mono text-[12px]" placeholder={"-----BEGIN CERTIFICATE-----\n在此粘贴证书内容\n-----END CERTIFICATE-----"}/>}
          </Field>
          <Field label="CA 根证书 / 中间证书链" required>
            <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-200 p-3"><input className="mt-0.5" type="checkbox" checked={reuseCa} onChange={(e) => setReuseCa(e.target.checked)}/><span><span className="block text-[13px] font-medium text-slate-700">复用目标 KMS 已注册的 CA 根证书</span><span className="mt-1 block text-[12px] text-slate-400">{service.ca}</span></span></label>
            {!reuseCa && <div className="mt-3"><FileDrop text="上传完整 CA 证书链" hint=".crt、.pem、.cer" accept=".crt,.pem,.cer" fileName={caFile} onFile={(name) => { setCaFile(name); setError(""); }} onError={setError}/></div>}
          </Field>
        </div>
        <button onClick={() => setAdvanced(!advanced)} className="mt-5 flex w-full items-center justify-between border-t border-slate-100 pt-4 text-[13px] font-medium text-slate-700"><span>高级选项 · 导入外部私钥{needsKey && <b className="ml-0.5 text-red-500">*</b>}</span><span className={`transition ${advanced ? "rotate-90" : ""}`}><Icon name="chevron" size={14}/></span></button>
        {advanced && <div className="mt-4 rounded-lg bg-slate-50 p-4">
          <p className="mb-3 text-[12px] leading-relaxed text-slate-500">仅当您的安全规范要求由外部统一生成私钥时使用；正常流程下系统将自动匹配节点本地生成的 CSR 私钥。</p>
          <FileDrop text="上传私钥文件" hint=".key、.pem" accept=".key,.pem" fileName={keyFile} onFile={(name) => { setKeyFile(name); setError(""); }} onError={setError}/>
          <input className="input mt-3" type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} placeholder="私钥密码（选填，若私钥已加密则需填写）" autoComplete="new-password"/>
        </div>}
        {validating && <div className="mt-5 space-y-2 rounded-lg border border-slate-200 p-4">
          {VALIDATION_STEPS.map((label, index) => <div key={label} className={`flex items-center gap-2 text-[12px] ${index <= step ? "text-slate-700" : "text-slate-300"}`}>
            <span className={`flex h-4 w-4 items-center justify-center rounded-full ${index < step ? "bg-emerald-500 text-white" : index === step ? "border-2 border-blue-500 border-t-transparent animate-spin" : "border border-slate-300"}`}>{index < step && <Icon name="check" size={10}/>}</span>{label}
          </div>)}
        </div>}
      </div>
      <ModalFooter onCancel={onClose} primary={validating ? "正在校验..." : "校验并启用证书"} icon="shield" onPrimary={submit} busy={validating}/>
    </div>
  </Overlay>;
}

function KmsFormModal({ service, services, referenceCount = 0, onClose, onSave }: { service?: KmsService; services: KmsService[]; referenceCount?: number; onClose: () => void; onSave: (draft: KmsDraft) => void }) {
  const locked = Boolean(service) && referenceCount > 0;
  const [draft, setDraft] = useState<KmsDraft>(() => service
    ? { name: service.name, host: service.host, port: String(service.port), ca: "", note: service.note }
    : { name: "", host: "", port: "5696", ca: "", note: "" });
  const [errors, setErrors] = useState<Partial<Record<keyof KmsDraft, string>>>({});
  const update = (key: keyof KmsDraft, value: string) => { setDraft((current) => ({ ...current, [key]: value })); setErrors((current) => ({ ...current, [key]: undefined })); };

  const validate = () => {
    const next: Partial<Record<keyof KmsDraft, string>> = {};
    const port = Number(draft.port);
    if (!draft.host.trim() || /\s/.test(draft.host.trim())) next.host = "请输入有效的访问地址";
    if (!/^\d+$/.test(draft.port) || port < 1 || port > 65535) next.port = "端口范围为 1-65535";
    const name = draft.name.trim();
    if (!name) next.name = "请输入 KMS 名称";
    else if (services.some((item) => item.id !== service?.id && item.name.toLowerCase() === name.toLowerCase())) next.name = "KMS 名称已存在";
    if (!service && !draft.ca) next.ca = "请上传 KMS 服务端 CA 根证书";
    setErrors(next);
    return !Object.keys(next).length;
  };

  return <Overlay onClose={onClose}>
    <div className="modal-card w-[620px]">
      <ModalHeader title={service ? "修改 KMS" : "新增 KMS"} subtitle={service ? service.name : "注册第三方 KMIP 密钥管理服务"} onClose={onClose}/>
      <div className="max-h-[72vh] overflow-y-auto px-6 py-5">
        <div className="info-alert mb-5"><span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-blue-100 text-[12px] font-bold text-blue-700">i</span><p>控制台仅保存 KMS 配置，不直接连接 KMS。节点关联后，访问地址与 CA 根证书会下发至节点，由节点直接与 KMS 建立 KMIP 连接，并为每个节点独立管理客户端证书。</p></div>
        {locked && <div role="alert" className="mb-5 flex items-start gap-2 rounded-lg border border-amber-100 bg-amber-50 px-3.5 py-2.5 text-[12px] leading-relaxed text-amber-700"><span className="mt-0.5 shrink-0"><Icon name="alert" size={13}/></span>该 KMS 已被 {referenceCount} 个节点关联，访问地址、访问端口与 CA 根证书已下发至节点，不允许修改。如需变更，请先解除所有节点关联。</div>}
        <div className="grid grid-cols-2 gap-4">
          <div className="col-span-2"><Field label="KMS 名称" required error={errors.name}><input className="input" value={draft.name} onChange={(e) => update("name", e.target.value)} placeholder="例如：生产环境 Vault KMS"/></Field></div>
          <Field label="服务类型"><div className="readonly-box text-slate-600">KMIP</div></Field>
          {locked
            ? <Field label="访问地址" required><div className="readonly-box text-slate-600">{draft.host}</div><p className="help">已下发至 {referenceCount} 个节点，不允许修改</p></Field>
            : <Field label="访问地址" required error={errors.host}><input className="input" value={draft.host} onChange={(e) => update("host", e.target.value)} placeholder="kms.example.com 或 172.20.66.10"/><p className="help">需确保关联节点可访问此地址</p></Field>}
          {locked
            ? <Field label="访问端口" required><div className="readonly-box text-slate-600">{draft.port}</div></Field>
            : <Field label="访问端口" required error={errors.port}><input className="input" inputMode="numeric" value={draft.port} onChange={(e) => update("port", e.target.value.replace(/\D/g, ""))}/></Field>}
          <div className="col-span-2"><Field label="CA 根证书" required={!service} error={errors.ca}>
            {locked
              ? <div className="readonly-box flex items-center gap-2 text-slate-600"><Icon name="file" size={14}/>{service?.ca}<span className="text-[12px] text-slate-400">（已下发，不允许替换）</span></div>
              : <FileDrop text={service ? "上传新的 CA 证书以替换" : "上传 KMS 服务端 CA 证书"} hint={service ? `当前：${service.ca}` : ".crt、.pem、.cer，单文件不超过 1MB"} accept=".crt,.pem,.cer" fileName={draft.ca} onFile={(name) => update("ca", name)} onError={(message) => setErrors((current) => ({ ...current, ca: message }))}/>}
          </Field></div>
          <div className="col-span-2"><Field label="备注"><textarea className="input h-20 resize-none" value={draft.note} onChange={(e) => update("note", e.target.value)} placeholder="记录用途、负责人或变更说明"/></Field></div>
        </div>
      </div>
      <div className="flex justify-end gap-2 border-t border-slate-200 bg-slate-50/60 px-6 py-4"><button onClick={onClose} className="secondary-btn">取消</button><button onClick={() => validate() && onSave(draft)} className="primary-btn">{service ? "保存修改" : "添加 KMS"}</button></div>
    </div>
  </Overlay>;
}

function AssociateNodesModal({ service, candidates, onClose, onConfirm }: { service: KmsService; candidates: Node[]; onClose: () => void; onConfirm: (nodeIds: number[]) => void }) {
  const [chosen, setChosen] = useState<number[]>([]);
  const toggle = (id: number) => setChosen((current) => current.includes(id) ? current.filter((item) => item !== id) : [...current, id]);

  return <Overlay onClose={onClose}>
    <div className="modal-card w-[520px]">
      <ModalHeader title="关联节点" subtitle={`将节点关联到 ${service.name}`} onClose={onClose}/>
      <div className="max-h-[60vh] overflow-y-auto px-6 py-5">
        {candidates.length ? <>
          <label className="mb-3 flex items-center gap-2 text-[12px] text-slate-500"><input type="checkbox" checked={chosen.length === candidates.length} onChange={(e) => setChosen(e.target.checked ? candidates.map((n) => n.id) : [])}/>全选（{candidates.length} 个未关联节点）</label>
          <div className="space-y-2">
            {candidates.map((node) => <label key={node.id} className={`flex cursor-pointer items-center gap-3 rounded-lg border p-3 ${chosen.includes(node.id) ? "border-blue-300 bg-blue-50/40" : "border-slate-200 hover:border-blue-200"}`}>
              <input type="checkbox" checked={chosen.includes(node.id)} onChange={() => toggle(node.id)}/>
              <span className="flex-1"><span className="block text-[13px] font-medium text-slate-700">{node.name}</span><span className="mt-0.5 block font-mono text-[11px] text-slate-400">{node.ip} · {node.type}</span></span>
              <span className={`flex items-center gap-1 text-[12px] ${node.online ? "text-emerald-600" : "text-slate-400"}`}><i className="h-1.5 w-1.5 rounded-full bg-current"/>{node.online ? "在线" : "离线"}</span>
            </label>)}
          </div>
          <p className="help mt-3">关联后需为每个节点单独生成 CSR 并导入客户端证书。</p>
        </> : <div className="py-10 text-center text-[13px] text-slate-500">所有节点均已关联此 KMS</div>}
      </div>
      <div className="flex justify-end gap-2 border-t border-slate-200 bg-slate-50/60 px-6 py-4"><button onClick={onClose} className="secondary-btn">取消</button><button disabled={!chosen.length} onClick={() => onConfirm(chosen)} className="primary-btn disabled:cursor-not-allowed disabled:bg-slate-300">确认关联{chosen.length ? `（${chosen.length}）` : ""}</button></div>
    </div>
  </Overlay>;
}

function ConfirmModal({ title, message, confirmLabel, onClose, onConfirm }: { title: string; message: string; confirmLabel: string; onClose: () => void; onConfirm: () => void }) {
  return <Overlay onClose={onClose} layer="z-[70]">
    <div className="modal-card w-[420px]">
      <div className="flex gap-3 px-6 py-5"><span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-red-50 text-red-500"><Icon name="alert" size={18}/></span><div><h2 className="text-sm font-semibold text-slate-900">{title}</h2><p className="mt-2 text-[12px] leading-relaxed text-slate-500">{message}</p></div></div>
      <div className="flex justify-end gap-2 border-t border-slate-200 bg-slate-50/60 px-6 py-4"><button onClick={onClose} className="secondary-btn">取消</button><button onClick={onConfirm} className="primary-btn bg-red-600 hover:bg-red-700">{confirmLabel}</button></div>
    </div>
  </Overlay>;
}

function Overlay({ children, onClose, layer = "z-[60]" }: { children: ReactNode; onClose: () => void; layer?: string }) {
  return <div className={`fixed inset-0 ${layer} flex items-center justify-center bg-slate-950/40 p-6 backdrop-blur-[1px]`} onMouseDown={(e) => e.target === e.currentTarget && onClose()}>{children}</div>;
}

function ModalHeader({ title, subtitle, onClose, disabled }: { title: string; subtitle: string; onClose: () => void; disabled?: boolean }) {
  return <div className="flex items-start justify-between border-b border-slate-200 px-6 py-4"><div><h2 className="text-[15px] font-semibold text-slate-900">{title}</h2><p className="mt-1 text-[12px] text-slate-400">{subtitle}</p></div><button disabled={disabled} aria-label="关闭" onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 disabled:opacity-40"><Icon name="close" size={18}/></button></div>;
}

function ModalFooter({ onCancel, primary, icon, onPrimary, busy }: { onCancel: () => void; primary: string; icon: string; onPrimary: () => void; busy?: boolean }) {
  return <div className="flex justify-end gap-2 border-t border-slate-200 bg-slate-50/60 px-6 py-4">
    <button disabled={busy} onClick={onCancel} className="secondary-btn disabled:opacity-50">取消</button>
    <button disabled={busy} onClick={onPrimary} className="primary-btn disabled:cursor-wait disabled:opacity-80">{busy ? <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-white border-t-transparent"/> : <Icon name={icon} size={15}/>}{primary}</button>
  </div>;
}

function ErrorAlert({ message, className = "mt-3" }: { message: string; className?: string }) {
  return <div role="alert" className={`flex items-start gap-2 rounded-lg border border-red-100 bg-red-50 px-3.5 py-2.5 text-[12px] leading-relaxed text-red-700 ${className}`}><span className="mt-0.5 shrink-0"><Icon name="alert" size={13}/></span>{message}</div>;
}

function Field({ label, required, error, children }: { label: string; required?: boolean; error?: string; children: ReactNode }) {
  return <div><span className="mb-1.5 block text-[12px] font-medium text-slate-700">{label}{required && <b className="ml-0.5 text-red-500">*</b>}</span>{children}{error && <p className="mt-1.5 text-[12px] text-red-500">{error}</p>}</div>;
}

function FileDrop({ text, hint, accept, fileName, onFile, onError }: { text: string; hint: string; accept: string; fileName: string; onFile: (name: string) => void; onError: (message: string) => void }) {
  const [dragging, setDragging] = useState(false);
  const handle = (file?: File) => {
    if (!file) return;
    const extension = `.${file.name.split(".").pop()?.toLowerCase() ?? ""}`;
    if (!accept.split(",").includes(extension)) return onError(`不支持的文件格式：${file.name}，请上传 ${accept.replace(/,/g, "、")} 文件`);
    if (file.size > MAX_FILE_SIZE) return onError("文件大小不能超过 1MB");
    onFile(file.name);
  };
  return <label onDragOver={(e) => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={(e) => { e.preventDefault(); setDragging(false); handle(e.dataTransfer.files[0]); }} className={`flex w-full cursor-pointer flex-col items-center rounded-lg border border-dashed px-4 py-5 text-center ${dragging ? "border-blue-400 bg-blue-50/50" : fileName ? "border-emerald-300 bg-emerald-50/30" : "border-slate-300 hover:border-blue-400 hover:bg-blue-50/30"}`}>
    <input type="file" accept={accept} className="sr-only" onChange={(e) => { handle(e.target.files?.[0]); e.target.value = ""; }}/>
    <span className={`mb-2 rounded-full p-2 ${fileName ? "bg-emerald-50 text-emerald-600" : "bg-blue-50 text-blue-600"}`}><Icon name={fileName ? "check" : "upload"} size={17}/></span>
    <span className="text-[13px] font-medium text-slate-700">{fileName || text}</span>
    <span className="mt-1 text-[12px] text-slate-400">{fileName ? "点击或拖拽以更换文件" : hint}</span>
  </label>;
}

function DetailSection({ title, children }: { title: string; children: ReactNode }) {
  return <section className="mt-6"><h3 className="mb-3 border-b border-slate-100 pb-2 text-[12px] font-semibold uppercase tracking-wider text-slate-400">{title}</h3><div className="space-y-3">{children}</div></section>;
}

function DetailRow({ label, value }: { label: string; value: ReactNode }) {
  return <div className="flex items-start justify-between gap-5 text-[12px]"><span className="shrink-0 text-slate-400">{label}</span><span className="text-right font-medium text-slate-700">{value}</span></div>;
}

function CopyValue({ value, display }: { value: string; display?: string }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 1200);
    } catch {
      setCopied(false);
    }
  };
  return <button title={value} onClick={copy} className="inline-flex items-center gap-1 font-mono text-blue-600">{copied ? "已复制" : display ?? value}<Icon name={copied ? "check" : "copy"} size={12}/></button>;
}

export default App;
