# 车联网攻击图生成工具

本项目是一个前后端分离的本地工具，用于车联网网络拓扑的模板选择、自然语言修改、版本保存、Mermaid 可视化，以及 Prolog 事实生成与编辑。

## 技术栈

- 前端: React + Vite + mermaid.js
- 后端: Python + FastAPI
- 拓扑描述: Mermaid 字符串

## 项目结构

```text
carvaltool/
├─ backend/
│  ├─ app/
│  │  ├─ main.py              # FastAPI 入口
│  │  ├─ schemas.py           # 请求/响应模型
│  │  ├─ template_store.py    # 预置模板
│  │  ├─ llm_service.py       # DeepSeek 调用
│  │  ├─ prolog_service.py    # Mermaid -> Prolog 事实生成与校验
│  │  └─ version_manager.py   # 版本管理与本地保存
│  └─ requirements.txt
├─ frontend/
│  ├─ src/
│  │  ├─ components/
│  │  │  ├─ TemplateSelector.jsx
│  │  │  ├─ PromptEditor.jsx
│  │  │  ├─ MermaidViewer.jsx
│  │  │  ├─ SaveSuccessModal.jsx
│  │  │  └─ PrologEditorPage.jsx
│  │  ├─ App.jsx
│  │  ├─ api.js
│  │  ├─ main.jsx
│  │  └─ styles.css
│  ├─ package.json
│  ├─ index.html
│  └─ vite.config.js
└─ README.md
```

## 后端功能

- 预置 3 个车联网模板（ECU、IVI、T-Box、CAN、Ethernet、V2X 等）
- 提供接口:
  - `GET /api/templates` 获取模板
  - `POST /api/modify` 根据提示词修改 Mermaid（DeepSeek）
  - `POST /api/save` 保存当前 Mermaid 到本地 user 目录，并记录版本索引
  - `POST /api/prolog/candidates` 识别攻击入口/目标候选
  - `POST /api/prolog/draft` 生成 Prolog 事实草稿
  - `POST /api/prolog/validate` 校验并规范化事实
  - `POST /api/prolog/save` 保存最终 Prolog 文件
- 版本文件保存路径:
  - `backend/user/<template_id>/<timestamp>_<uuid>.mmd`
  - 索引: `backend/user/version_index.json`
- Prolog 文件保存路径:
  - `backend/prolog/<timestamp>_<uuid>.P`

## 前端功能

- 模板选择
- “直接使用模板”或“提示词修改”
- Mermaid 代码手工编辑
- Mermaid 图实时渲染（自动刷新）
- 保存结果与版本信息展示
- 拓扑保存后弹窗提示“拓扑已保存！”，可进入下一步
- Prolog 数据生成页支持:
  - 自动候选攻击入口/攻击目标（可多选）
  - 自动生成 `ecuOnBus/differentBus/differentGTW/busTypeBroadcast`
  - 漏洞事实输入预留（`vulExists`）
  - Prolog 事实可编辑、可校验、可保存

## 本地启动步骤

## 1) 启动后端

```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

后端启动后可访问:
- `http://localhost:8000/api/health`
- `http://localhost:8000/docs`

## 2) 启动前端

```bash
cd frontend
# 可选: 复制环境变量
# cp .env.example .env
npm install
npm run dev
```

打开浏览器访问:
- `http://localhost:5173`

## DeepSeek 配置说明

默认读取以下环境变量（未设置时使用代码内默认值）:

- `DEEPSEEK_API_KEY`
- `DEEPSEEK_BASE_URL`（默认 `https://api.deepseek.com`）
- `DEEPSEEK_MODEL`（默认 `deepseek-v4-pro`）
- `DEEPSEEK_REASONING_EFFORT`
- `DEEPSEEK_TIMEOUT_SECONDS`

## 典型数据流

1. 模板加载（`GET /api/templates`）
2. 用户选择模板
3. 可选提示词修改（`POST /api/modify`）
4. 保存拓扑（`POST /api/save`）
5. 弹窗确认后进入 Prolog 数据生成页
6. 候选识别（`POST /api/prolog/candidates`）
7. 生成草稿（`POST /api/prolog/draft`）并允许用户编辑
8. 校验（`POST /api/prolog/validate`）并保存（`POST /api/prolog/save`）
