# 车联网攻击图生成工具

本项目是一个前后端分离的本地工具，用于车联网网络拓扑的模板选择、自然语言修改、Mermaid 可视化、Prolog 事实生成，以及基于 CARVAL 推理引擎的攻击图生成与 TARA 风险评估。

## 技术栈

- 前端: React + Vite + mermaid.js
- 后端: Python + FastAPI
- 推理引擎: CARVAL (Docker) + Prolog
- 风险评估: Shapley 值 + Minimax 博弈论 + ISO/SAE 21434 TARA
- 大模型: DeepSeek（用于拓扑修改、漏洞推荐、Fea/Imp 打分、报告生成）

## 项目结构

```text
AttackGTool/
├─ backend/
│  ├─ app/
│  │  ├─ main.py                  # FastAPI 入口
│  │  ├─ schemas.py               # 请求/响应模型
│  │  ├─ template_store.py        # 预置模板
│  │  ├─ llm_service.py           # DeepSeek API 封装
│  │  ├─ prolog_service.py        # Mermaid -> Prolog 事实生成、校验、LLM 打分
│  │  ├─ version_manager.py       # 拓扑版本管理
│  │  ├─ workspace_store.py       # 工作区历史记录管理
│  │  ├─ attack_graph_service.py  # Docker CARVAL 攻击图生成
│  │  └─ tara_report_service.py   # TARA 风险评估（Shapley + Minimax + 报告）
│  ├─ attackgraph/                # 攻击图输出目录
│  ├─ prolog/                     # Prolog 文件存档
│  ├─ user/                       # 拓扑版本存档
│  ├─ workspace/                  # 工作区项目目录
│  ├─ vul_exist.csv               # 车载漏洞库
│  ├─ datalog.P                   # CARVAL 推理规则（参考用，实际在 Docker 镜像内）
│  └─ requirements.txt
├─ frontend/
│  ├─ src/
│  │  ├─ components/
│  │  │  ├─ TemplateSelector.jsx      # 模板选择器
│  │  │  ├─ PromptEditor.jsx         # 提示词编辑
│  │  │  ├─ MermaidViewer.jsx        # Mermaid 实时渲染
│  │  │  ├─ SaveSuccessModal.jsx     # 保存成功弹窗
│  │  │  ├─ PrologEditorPage.jsx     # Prolog 事实编辑与漏洞推荐
│  │  │  ├─ AttackGraphPage.jsx      # 攻击图展示与 Shapley 排名
│  │  │  └─ HistoryPage.jsx          # 历史记录浏览
│  │  ├─ App.jsx
│  │  ├─ api.js
│  │  ├─ main.jsx
│  │  └─ styles.css
│  ├─ package.json
│  ├─ index.html
│  └─ vite.config.js
├─ data/
│  ├─ risk_assessment.py        # DOT -> 风险值计算与 PNG/PDF 渲染
│  └─ input_IVN.P               # CARVAL 推理输入文件
├─ score_stand.txt              # ISO/SAE 21434 Fea/Imp 评分标准
├─ report_generate.py           # 离线 TARA 报告生成脚本
└─ README.md
```

## 后端功能

### API 端点

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/templates` | 获取预置车联网拓扑模板 |
| POST | `/api/modify` | 基于提示词使用 DeepSeek 修改 Mermaid 拓扑 |
| POST | `/api/save` | 保存拓扑版本到工作区 |
| GET | `/api/history` | 获取历史版本记录 |
| POST | `/api/prolog/candidates` | LLM 识别攻击入口/目标候选（含 Fea 打分） |
| POST | `/api/prolog/draft` | 生成 Prolog 事实草稿 |
| POST | `/api/prolog/validate` | 校验并规范化 Prolog 事实 |
| POST | `/api/prolog/save` | 保存 Prolog 事实文件 |
| POST | `/api/vulnerabilities/context` | 获取拓扑实体与漏洞库上下文 |
| POST | `/api/vulnerabilities/recommend` | LLM 推荐漏洞事实（含 Fea/Imp 打分） |
| POST | `/api/attackgraph/generate` | 调用 Docker CARVAL 生成攻击图 |
| POST | `/api/attackgraph/report` | 生成 TARA 风险评估报告（Shapley + Minimax） |
| GET | `/api/attackgraph/files/{file_name}` | 下载攻击图文件（PNG/DOT/MD） |

### Fea/Imp LLM 自动打分

漏洞事实（`vulExists`）和攻击入口（`attackerCanAccess`）的 Fea/Imp 数值由 DeepSeek 大模型根据 `score_stand.txt` 中的 ISO/SAE 21434 评分标准自动评定，而非使用预定义固定值。LLM 会综合考虑：

- 实体在拓扑中的角色与暴露程度（IVI/T-Box vs 深度嵌入式 ECU）
- 攻击通道类型（WiFi/蜂窝/蓝牙/物理/OBD）
- 漏洞语义对安全/财务/运行/隐私四个维度的综合影响
- 取四个影响维度中最高等级作为综合 Imp

LLM 打分的节点在界面上会标注 `LLM SCORE` 标签。

### 攻击图生成

需要 Docker 环境与 `carval-final` 镜像。流程：

1. 保存的 Prolog 事实文件复制为 `data/input_IVN.P`
2. `docker run carval-final` 执行 CARVAL Prolog 推理引擎
3. 生成 `AttackGraph.dot`（攻击路径图）
4. `data/risk_assessment.py` 计算各节点的 fea/imp/risk 值并渲染 PNG/PDF
5. 前端展示攻击图 PNG，右侧显示 Shapley 值漏洞危害排名

### TARA 风险评估报告

基于攻击图 DOT 数据，执行：

1. **风险值解析**：从 DOT 节点标签提取 fea/imp/risk
2. **攻击路径提取**：使用 networkx 提取从入口到目标的所有简单路径
3. **加权 Shapley 值计算**：蒙特卡洛采样评估每个漏洞在攻击网络中的边际贡献
4. **Minimax 博弈纳什均衡**：线性规划求解最优防御资源分配
5. **DeepSeek 报告生成**：调用 DeepSeek Reasoner 生成专业 Markdown 评估报告

## 前端功能

- 3 个预置车联网拓扑模板（基础车内网络、ADAS 分区架构、V2X 车路云协同）
- "直接使用模板"或"提示词修改"（DeepSeek）
- Mermaid 代码手工编辑 + 实时渲染
- 拓扑保存后弹窗确认，可进入下一步
- **Prolog 数据生成页**:
  - LLM 自动候选攻击入口/目标（标注 `LLM SCORE`）
  - 自动生成 `ecuOnBus/differentBus/differentGTW/busTypeBroadcast`
  - LLM 漏洞推荐面板（标注 `LLM SCORE`），可采纳到编辑区
  - 手动添加漏洞事实，输入框旁有评分区间提示
  - Prolog 事实可编辑、可校验、可保存
- **攻击图展示页**:
  - 攻击图 PNG 可视化 + DOT 文件下载
  - 右侧 Shapley 漏洞危害排名面板（金银铜高亮前三名）
  - TARA 风险评估报告生成与下载

## 本地启动步骤

### 前置条件

- Python 3.10+
- Node.js 18+
- Docker（用于攻击图生成）

### 1) 加载 CARVAL Docker 镜像

```bash
docker load -i carval-final.tar
```

### 2) 启动后端

```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

后端启动后可访问:
- `http://localhost:8000/api/health`
- `http://localhost:8000/docs`

### 3) 启动前端

```bash
cd frontend
npm install
npm run dev
```

打开浏览器访问 `http://localhost:5173`

## DeepSeek 配置

默认读取以下环境变量（未设置时使用代码内默认值）:

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `DEEPSEEK_API_KEY` | `your_API_KEY` | API 密钥（需替换为真实密钥） |
| `DEEPSEEK_BASE_URL` | `https://api.deepseek.com` | API 地址 |
| `DEEPSEEK_MODEL` | `deepseek-v4-pro` | 模型名称 |
| `DEEPSEEK_REASONING_EFFORT` | `high` | 推理力度 |
| `DEEPSEEK_TIMEOUT_SECONDS` | `60` | 超时秒数 |

## 评分标准

`score_stand.txt` 定义了基于 **ISO/SAE 21434:2021** 的 Fea/Imp 评分标准，包括：

- **Fea（可行性）**：攻击潜力法 / CVSS 法 / 攻击向量法，映射为 Fea01-Fea10
- **Imp（影响）**：安全/财务/运行/隐私四维度，取最高等级，映射为 Imp01-Imp18
- **Risk** = Fea × Imp
- 车联网典型场景的实体角色、通道类型、漏洞语义评分参考

LLM 在打分时以此为准则。可随时修改此文件来调整评分策略。

## 典型数据流

1. 模板加载（`GET /api/templates`）
2. 用户选择模板，可选提示词修改（`POST /api/modify`）
3. 保存拓扑（`POST /api/save`）
4. 弹窗确认后进入 Prolog 数据生成页
5. LLM 候选识别（`POST /api/prolog/candidates`）
6. LLM 漏洞推荐（`POST /api/vulnerabilities/recommend`）
7. 用户确认候选并添加漏洞 → 生成事实草稿（`POST /api/prolog/draft`）
8. 校验（`POST /api/prolog/validate`）→ 保存（`POST /api/prolog/save`）
9. Docker CARVAL 生成攻击图（`POST /api/attackgraph/generate`）
10. 前端展示攻击图 PNG + Shapley 漏洞危害排名
11. 生成 TARA 风险评估报告（`POST /api/attackgraph/report`）
