import { useEffect, useMemo, useState } from "react";
import { fetchTemplates, modifyTopology, saveTopology } from "./api";
import AttackGraphPage from "./components/AttackGraphPage";
import HistoryPage from "./components/HistoryPage";
import MermaidViewer from "./components/MermaidViewer";
import PrologEditorPage from "./components/PrologEditorPage";
import PromptEditor from "./components/PromptEditor";
import SaveSuccessModal from "./components/SaveSuccessModal";
import TemplateSelector from "./components/TemplateSelector";

const EMPTY_STATUS = { type: "", message: "" };

export default function App() {
  const [viewMode, setViewMode] = useState("topology");
  const [templates, setTemplates] = useState([]);
  const [selectedTemplateId, setSelectedTemplateId] = useState("");
  const [mermaidText, setMermaidText] = useState("");
  const [prompt, setPrompt] = useState("");
  const [status, setStatus] = useState(EMPTY_STATUS);
  const [lastActionMode, setLastActionMode] = useState("direct");
  const [lastSavedRecord, setLastSavedRecord] = useState(null);
  const [loading, setLoading] = useState(false);
  const [modifying, setModifying] = useState(false);
  const [saving, setSaving] = useState(false);
  const [showSaveModal, setShowSaveModal] = useState(false);
  const [prologMermaidSnapshot, setPrologMermaidSnapshot] = useState("");
  const [prologSourceVersionId, setPrologSourceVersionId] = useState("");
  const [prologAutoGenerateKey, setPrologAutoGenerateKey] = useState(0);
  const [savedPrologRecord, setSavedPrologRecord] = useState(null);

  const selectedTemplate = useMemo(
    () => templates.find((item) => item.id === selectedTemplateId),
    [templates, selectedTemplateId]
  );

  useEffect(() => {
    async function loadTemplates() {
      setLoading(true);
      try {
        const data = await fetchTemplates();
        setTemplates(data.templates || []);
        if (data.templates?.length) {
          const first = data.templates[0];
          setSelectedTemplateId(first.id);
          setMermaidText(first.mermaid);
          setStatus({ type: "info", message: `已加载默认模板：${first.name}` });
        }
      } catch (e) {
        setStatus({ type: "error", message: `模板加载失败：${e.message}` });
      } finally {
        setLoading(false);
      }
    }

    loadTemplates();
  }, []);

  function handleTemplateSelect(templateId) {
    const target = templates.find((item) => item.id === templateId);
    if (!target) return;
    setSelectedTemplateId(templateId);
    setMermaidText(target.mermaid);
    setPrompt("");
    setLastActionMode("direct");
    setStatus({ type: "info", message: `已切换模板：${target.name}` });
  }

  async function handleApplyPrompt() {
    if (!mermaidText.trim()) {
      setStatus({ type: "error", message: "当前 Mermaid 为空，无法修改。" });
      return;
    }
    if (!prompt.trim()) {
      setStatus({ type: "error", message: "请输入提示词后再执行修改。" });
      return;
    }

    setModifying(true);
    try {
      const result = await modifyTopology({
        mermaid: mermaidText,
        prompt
      });
      setMermaidText(result.modified_mermaid);
      setLastActionMode("llm");
      setStatus({ type: "success", message: "提示词修改完成，图已自动刷新。" });
    } catch (e) {
      setStatus({ type: "error", message: `提示词修改失败：${e.message}` });
    } finally {
      setModifying(false);
    }
  }

  async function handleSave(modeOverride, mermaidOverride) {
    const contentToSave = (mermaidOverride || mermaidText).trim();
    if (!contentToSave) {
      setStatus({ type: "error", message: "当前 Mermaid 为空，无法保存。" });
      return;
    }

    const mode = modeOverride || lastActionMode;
    setSaving(true);
    try {
      const result = await saveTopology({
        template_id: selectedTemplate?.id || "custom",
        template_name: selectedTemplate?.name || "Custom Topology",
        mermaid: contentToSave,
        mode,
        prompt: mode === "llm" ? prompt : ""
      });
      setLastSavedRecord(result.record);
      setStatus({
        type: "success",
        message: `保存成功：${result.record.file_name}`
      });
      setPrologMermaidSnapshot(contentToSave);
      setPrologSourceVersionId(result.record.version_id || "");
      setSavedPrologRecord(null);
      setShowSaveModal(true);
    } catch (e) {
      setStatus({ type: "error", message: `保存失败：${e.message}` });
    } finally {
      setSaving(false);
    }
  }

  function handleManualEdit(value) {
    setMermaidText(value);
    setLastActionMode("manual");
  }

  const disableActions = loading || modifying || saving;

  if (viewMode === "history") {
    return (
      <div className="app">
        <header className="header">
          <h1>历史记录</h1>
          <p>查看按拓扑版本归档的 Prolog、攻击图和风险评估报告</p>
        </header>
        <HistoryPage onBack={() => setViewMode("topology")} />
      </div>
    );
  }

  if (viewMode === "prolog" || viewMode === "attackgraph") {
    return (
      <div className="app">
        <header className="header">
          <h1>攻击图生成工具</h1>
          <p>步骤2：选择候选事实，编辑并保存 Prolog 输入文件，然后生成攻击图</p>
        </header>
        <div hidden={viewMode !== "prolog"}>
          <PrologEditorPage
            mermaidText={prologMermaidSnapshot || mermaidText}
            sourceVersionId={prologSourceVersionId}
            autoGenerateKey={prologAutoGenerateKey}
            onPrologSaved={(record) => {
              setSavedPrologRecord(record);
              setViewMode("attackgraph");
            }}
            onBack={() => {
              setViewMode("topology");
              setPrologAutoGenerateKey(0);
            }}
          />
        </div>
        {viewMode === "attackgraph" ? (
          <AttackGraphPage
            prologRecord={savedPrologRecord}
            onBackToProlog={() => setViewMode("prolog")}
            onBackToTopology={() => setViewMode("topology")}
          />
        ) : null}
      </div>
    );
  }

  if (viewMode === "attackgraph") {
    return (
      <div className="app">
        <header className="header">
          <h1>攻击图生成工具</h1>
          <p>步骤3：基于已保存的 Prolog 事实调用推理引擎生成攻击图</p>
        </header>
        <AttackGraphPage
          prologRecord={savedPrologRecord}
          onBackToProlog={() => setViewMode("prolog")}
          onBackToTopology={() => setViewMode("topology")}
        />
      </div>
    );
  }

  return (
    <div className="app">
      <header className="header">
        <h1>攻击图生成工具</h1>
        <p>步骤1：定义网络拓扑并保存，然后进入 Prolog 数据生成</p>
        <button type="button" onClick={() => setViewMode("history")}>
          历史记录
        </button>
      </header>

      <div className="layout">
        <aside className="panel">
          <TemplateSelector
            templates={templates}
            selectedTemplateId={selectedTemplateId}
            onSelect={handleTemplateSelect}
          />
          <PromptEditor
            prompt={prompt}
            onPromptChange={setPrompt}
            onApplyPrompt={handleApplyPrompt}
            onSaveDirect={() => {
              const source = selectedTemplate?.mermaid || mermaidText;
              setMermaidText(source);
              handleSave("direct", source);
            }}
            onSaveCurrent={() => handleSave()}
            disableActions={disableActions}
          />
          <section>
            <h2>3) Mermaid 文本编辑</h2>
            <textarea
              className="mermaid-input"
              value={mermaidText}
              onChange={(e) => handleManualEdit(e.target.value)}
            />
          </section>
          {status.message ? <div className={`status ${status.type}`}>{status.message}</div> : null}
          {lastSavedRecord ? (
            <div className="save-info">
              <div>版本ID: {lastSavedRecord.version_id}</div>
              <div>保存路径: {lastSavedRecord.file_path}</div>
              <div>时间: {new Date(lastSavedRecord.created_at).toLocaleString()}</div>
            </div>
          ) : null}
        </aside>

        <main className="viewer">
          <h2>4) 拓扑图可视化</h2>
          <MermaidViewer mermaidText={mermaidText} />
        </main>
      </div>

      <SaveSuccessModal
        open={showSaveModal}
        onNext={() => {
          setShowSaveModal(false);
          setPrologAutoGenerateKey(Date.now());
          setViewMode("prolog");
        }}
        onClose={() => setShowSaveModal(false)}
      />
    </div>
  );
}
