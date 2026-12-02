# i2Backup KMS 加密原型

i2Backup 备份系统的 **KMS 加密功能前端原型**，基于 Figma Make 生成的 React + Vite + Tailwind CSS 高保真交互 Demo。覆盖节点与 KMS 关联、客户端证书生命周期管理、备份数据压缩加密配置、恢复任务中备份集加密信息展示等核心交互流程。

> ⚠️ 本仓库为**前端原型**，无真实后端。所有 KMS 服务、节点、证书、密钥数据均为内置模拟数据，用于交互与流程演示。

## 功能概览

| 页面 | 说明 |
|---|---|
| **节点管理** | 节点列表（备份服务器/客户端），展示各节点关联的 KMS 及证书状态（未配置 / 待签发 / 已生效 / 即将过期 / 已过期），支持生成 CSR、导出 CSR、导入签发证书、解除关联 |
| **KMS 管理** | 第三方 KMS（Vault、Thales、Entrust、Fortanix）的增删改查；按 KMS 查看节点关联详情；KMIP mTLS 连接测试；批量生成 CSR；证书过期告警 |
| **备份规则 · 新建** | 向导式页面，"压缩加密"页签支持两种密钥来源：<br>· **本地密钥**：节点本地生成密钥<br>· **第三方 KMS**：源端/目的端节点关联同一 KMS 且证书有效时，点击「选择密钥」弹窗展示经节点从 KMS 获取的密钥列表（分页 + 搜索），单选后回填并提示选中密钥信息 |
| **恢复任务 · 新建** | 备份集列表，展示 KMS 加密详情（KMS 服务 / 密钥 ID / 密钥类型 / 描述），支持恢复配置 |

### 原型核心设定

- **控制台不直连 KMS**：只有节点通过 KMIP 协议（mTLS 客户端证书）访问 KMS，密钥列表由节点代为获取
- **证书生命周期**：生成 CSR → 人工导出提交 CA → 导入签发证书 → 状态跟踪（剩余天数、即将过期告警）
- 一处改造亮点：备份规则页第三方 KMS 密钥选择为**弹窗分页选择**（每页 5 条，支持按密钥 ID/描述搜索）

## 技术栈

- **React 19** + React DOM 19
- **Vite 8**（`@vitejs/plugin-react`）
- **Tailwind CSS v4**（`@tailwindcss/vite`，无配置文件，全局样式在 `src/index.css`）
- **TypeScript 5.7**
- 格式化工具：oxfmt
- 工具链约定：`.mise.toml`（Node 22 / pnpm 10）

## 快速开始

```bash
# 安装依赖（任选其一）
npm install        # 或 pnpm install

# 启动开发服务器（默认 http://localhost:8443）
npm run dev        # 或 pnpm dev

# 生产构建（输出到 dist/）
npm run build

# 预览构建产物
npm run preview

# 代码格式化
npm run format
```

启动后访问 http://localhost:8443 ，左侧菜单进入「备份&恢复 → 备份规则」即可体验密钥选择弹窗。

## 目录结构

```
├── index.html              # Vite HTML 入口（#root 挂载点）
├── package.json            # 依赖与脚本
├── vite.config.ts          # Vite 配置（React + Tailwind v4 + @ 别名 + 8443 端口）
├── tsconfig.json           # TS 配置
├── src/
│   ├── main.tsx            # React 入口，挂载 App
│   ├── App.tsx             # 全部页面与业务逻辑（单文件原型，~1500 行）
│   ├── index.css           # Tailwind v4 引入 + 全局样式/组件类
│   └── vite-env.d.ts       # Vite 类型声明
├── public/                 # 静态资源（favicon）
├── artifacts/              # 《KMS及备份数据加密需求规格说明书.docx》
└── .figma/                 # Figma Make 平台配置
```

### 关键代码位置（`src/App.tsx`）

| 内容 | 位置 |
|---|---|
| 模拟 KMS 服务 / 节点数据 | `initialServices`、`createInitialNodes()` |
| 模拟 KMS 密钥目录 | `KMS_KEY_CATALOG` |
| 备份规则页（压缩加密） | `BackupRulePage` |
| 密钥选择弹窗（分页+搜索） | `KeyPickerModal`（每页条数 `KEY_PAGE_SIZE`） |
| 弹窗基础设施 | `Overlay` / `ModalHeader` / `ModalFooter` |

## 需求文档

- [artifacts/KMS及备份数据加密需求规格说明书.docx](artifacts/KMS及备份数据加密需求规格说明书.docx)

## 备注

- 项目由 Figma Make 生成，页面数据均为模拟数据，刷新不持久化。
- 首次提交已推送到 GitHub：<https://github.com/shaw0825/i2backup-kms>
