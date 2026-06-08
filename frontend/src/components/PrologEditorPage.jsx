import { useEffect, useMemo, useRef, useState } from "react";
import {
  fetchPrologCandidates,
  fetchVulnerabilityContext,
  generatePrologDraft,
  recommendVulnerabilities,
  savePrologFacts,
  validatePrologFacts
} from "../api";

export default function PrologEditorPage({ mermaidText, sourceVersionId, autoGenerateKey, onBack, onPrologSaved }) {
  const [loadingCandidates, setLoadingCandidates] = useState(false);
  const [attackEntries, setAttackEntries] = useState([]);
  const [attackGoals, setAttackGoals] = useState([]);
  const [topologyFacts, setTopologyFacts] = useState([]);
  const [warnings, setWarnings] = useState([]);
  const [selectedEntries, setSelectedEntries] = useState([]);
  const [selectedGoals, setSelectedGoals] = useState([]);
  const [components, setComponents] = useState([]);
  const [topologyEntities, setTopologyEntities] = useState([]);
  const [vulnerabilityLibrary, setVulnerabilityLibrary] = useState([]);
  const [selectedVulnerabilityFacts, setSelectedVulnerabilityFacts] = useState([]);
  const [recommendedVulnerabilityFacts, setRecommendedVulnerabilityFacts] = useState([]);
  const [vulnerabilityWarnings, setVulnerabilityWarnings] = useState([]);
  const [recommendingVulnerabilities, setRecommendingVulnerabilities] = useState(false);
  const [manualVulnerability, setManualVulnerability] = useState({
    entity: "",
    component: "",
    vulnerabilityId: "",
    feasibility: "",
    impact: ""
  });

  const [draftLoading, setDraftLoading] = useState(false);
  const [factsText, setFactsText] = useState("");
  const [draftStats, setDraftStats] = useState(null);
  const [showGeneratedConfirm, setShowGeneratedConfirm] = useState(false);
  const [initialGenerating, setInitialGenerating] = useState(Boolean(autoGenerateKey));
  const autoRunRef = useRef(false);

  const [validating, setValidating] = useState(false);
  const [validationErrors, setValidationErrors] = useState([]);
  const [validationMessage, setValidationMessage] = useState("");

  const [saving, setSaving] = useState(false);
  const [saveRecord, setSaveRecord] = useState(null);
  const [status, setStatus] = useState("");

  const disableButtons = loadingCandidates || draftLoading || validating || saving || recommendingVulnerabilities;

  useEffect(() => {
    async function runInitialFlow() {
      if (!mermaidText.trim()) return;
      setStatus("");
      setValidationErrors([]);
      setValidationMessage("");

      const shouldAutoGenerate = Boolean(autoGenerateKey) && !autoRunRef.current;
      if (shouldAutoGenerate) {
        autoRunRef.current = true;
        setInitialGenerating(true);
      } else {
        setLoadingCandidates(true);
      }

      try {
        const [data, vulContext] = await Promise.all([
          fetchPrologCandidates({ mermaid: mermaidText }),
          fetchVulnerabilityContext({ mermaid: mermaidText })
        ]);
        const entries = data.attack_entries || [];
        const goals = data.attack_goals || [];
        const entryDefaults = entries.slice(0, 1);
        const goalDefaults = goals.slice(0, 1);
        const entities = vulContext.entities || [];
        const defaultEntity = entities[0] || null;
        const defaultComponent = defaultEntity?.component_guess || (vulContext.components || [])[0] || "";
        const defaultVulnerability = (vulContext.vulnerabilities || []).find(
          (item) => item.component === defaultComponent
        );

        setAttackEntries(entries);
        setAttackGoals(goals);
        setTopologyFacts(data.topology_facts || []);
        setWarnings(data.warnings || []);
        setSelectedEntries(entryDefaults);
        setSelectedGoals(goalDefaults);
        setComponents(vulContext.components || []);
        setTopologyEntities(entities);
        setVulnerabilityLibrary(vulContext.vulnerabilities || []);
        setRecommendedVulnerabilityFacts([]);
        setVulnerabilityWarnings([]);
        setManualVulnerability({
          entity: defaultEntity?.entity || "",
          component: defaultComponent,
          vulnerabilityId: defaultVulnerability?.id || "",
          feasibility: "",
          impact: ""
        });

        if (shouldAutoGenerate) {
          const draft = await generatePrologDraft({
            mermaid: mermaidText,
            selected_attack_entries: entryDefaults,
            selected_attack_goals: goalDefaults,
            extra_vulnerability_facts: []
          });
          setFactsText(draft.facts_text || "");
          setDraftStats({
            topology: draft.topology_fact_count,
            entry: draft.entry_fact_count,
            goal: draft.goal_fact_count,
            vulnerability: draft.vulnerability_fact_count
          });
          setStatus("已生成事实草稿，可继续编辑、校验并保存。");
          setShowGeneratedConfirm(true);
        } else {
          setStatus("候选入口/目标识别完成，请确认后生成事实草稿。");
        }
      } catch (e) {
        setStatus(`候选识别失败：${e.message}`);
      } finally {
        setLoadingCandidates(false);
        setInitialGenerating(false);
      }
    }

    runInitialFlow();
  }, [mermaidText, autoGenerateKey]);

  const componentVulnerabilities = useMemo(() => {
    return vulnerabilityLibrary.filter((item) => item.component === manualVulnerability.component);
  }, [manualVulnerability.component, vulnerabilityLibrary]);

  const selectedVulnerability = useMemo(() => {
    return vulnerabilityLibrary.find((item) => item.id === manualVulnerability.vulnerabilityId);
  }, [manualVulnerability.vulnerabilityId, vulnerabilityLibrary]);

  const allVulnerabilityFacts = useMemo(() => {
    return selectedVulnerabilityFacts;
  }, [selectedVulnerabilityFacts]);

  const vulnerabilityFactCount = useMemo(() => {
    const facts = new Set(selectedVulnerabilityFacts);
    if (factsText.trim()) {
      factsText
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.startsWith("vulExists(") && line.endsWith("."))
        .forEach((line) => facts.add(line));
    }
    return facts.size;
  }, [factsText, selectedVulnerabilityFacts]);

  function toggleSelection(current, setCurrent, value) {
    if (current.includes(value)) {
      setCurrent(current.filter((item) => item !== value));
    } else {
      setCurrent([...current, value]);
    }
  }

  function normalizeScore(prefix, value) {
    const trimmed = String(value || "").trim();
    if (!trimmed) return `${prefix}00`;
    if (/^[A-Za-z]+\d+$/.test(trimmed)) return trimmed;
    const numeric = Number.parseInt(trimmed, 10);
    if (Number.isNaN(numeric)) return `${prefix}${trimmed}`;
    return `${prefix}${String(numeric).padStart(2, "0")}`;
  }

  function addVulnerabilityFact(fact) {
    const normalized = fact.trim().endsWith(".") ? fact.trim() : `${fact.trim()}.`;
    if (!normalized || selectedVulnerabilityFacts.includes(normalized)) return;
    setSelectedVulnerabilityFacts([...selectedVulnerabilityFacts, normalized]);
    if (factsText.trim() && !factsText.split(/\r?\n/).map((line) => line.trim()).includes(normalized)) {
      setFactsText(`${factsText.trim()}\n${normalized}`);
    }
  }

  function removeVulnerabilityFact(fact) {
    setSelectedVulnerabilityFacts(selectedVulnerabilityFacts.filter((item) => item !== fact));
    setFactsText(
      factsText
        .split(/\r?\n/)
        .filter((line) => line.trim() !== fact)
        .join("\n")
    );
  }

  function handleEntityChange(entity) {
    const target = topologyEntities.find((item) => item.entity === entity);
    const component = target?.component_guess || manualVulnerability.component;
    const firstVulnerability = vulnerabilityLibrary.find((item) => item.component === component);
    setManualVulnerability({
      ...manualVulnerability,
      entity,
      component,
      vulnerabilityId: firstVulnerability?.id || ""
    });
  }

  function handleComponentChange(component) {
    const firstVulnerability = vulnerabilityLibrary.find((item) => item.component === component);
    setManualVulnerability({
      ...manualVulnerability,
      component,
      vulnerabilityId: firstVulnerability?.id || ""
    });
  }

  function handleAddManualVulnerability() {
    if (!manualVulnerability.entity || !selectedVulnerability) return;
    const fea = normalizeScore("Fea", manualVulnerability.feasibility);
    const imp = normalizeScore("Imp", manualVulnerability.impact);
    addVulnerabilityFact(
      `vulExists(${manualVulnerability.entity}, '${selectedVulnerability.vulnerability}', '${fea}', '${imp}').`
    );
  }

  async function handleRecommendVulnerabilities() {
    setRecommendingVulnerabilities(true);
    setVulnerabilityWarnings([]);
    setRecommendedVulnerabilityFacts([]);
    try {
      const result = await recommendVulnerabilities({ mermaid: mermaidText });
      setRecommendedVulnerabilityFacts(result.facts || []);
      setVulnerabilityWarnings(result.warnings || []);
      if (!(result.facts || []).length && !(result.warnings || []).length) {
        setVulnerabilityWarnings(["模型未返回漏洞事实推荐。"]);
      }
    } catch (e) {
      setVulnerabilityWarnings([`漏洞事实推荐失败：${e.message}`]);
    } finally {
      setRecommendingVulnerabilities(false);
    }
  }

  async function handleGenerateDraft() {
    setDraftLoading(true);
    setShowGeneratedConfirm(false);
    setValidationErrors([]);
    setValidationMessage("");
    try {
      const data = await generatePrologDraft({
        mermaid: mermaidText,
        selected_attack_entries: selectedEntries,
        selected_attack_goals: selectedGoals,
        extra_vulnerability_facts: allVulnerabilityFacts
      });
      setFactsText(data.facts_text || "");
      setDraftStats({
        topology: data.topology_fact_count,
        entry: data.entry_fact_count,
        goal: data.goal_fact_count,
        vulnerability: data.vulnerability_fact_count
      });
      setStatus("已生成事实草稿，可继续编辑、校验并保存。");
      setShowGeneratedConfirm(true);
    } catch (e) {
      setStatus(`生成草稿失败：${e.message}`);
    } finally {
      setDraftLoading(false);
    }
  }

  async function handleValidate() {
    if (!factsText.trim()) {
      setValidationErrors(["事实内容为空，无法校验。"]);
      setValidationMessage("");
      return;
    }
    setValidating(true);
    setValidationErrors([]);
    setValidationMessage("");
    try {
      const data = await validatePrologFacts({ facts_text: factsText });
      if (data.valid) {
        setFactsText(data.normalized_text || factsText);
        setValidationMessage("语法校验通过。");
      } else {
        setValidationErrors(data.errors || ["校验未通过。"]);
      }
    } catch (e) {
      setValidationErrors([`校验失败：${e.message}`]);
    } finally {
      setValidating(false);
    }
  }

  async function handleSaveProlog() {
    if (!factsText.trim()) {
      setValidationErrors(["事实内容为空，无法保存。"]);
      return;
    }
    setSaving(true);
    setValidationErrors([]);
    setValidationMessage("");
    try {
      const validation = await validatePrologFacts({ facts_text: factsText });
      if (!validation.valid) {
        setValidationErrors(validation.errors || ["保存前校验失败。"]);
        return;
      }

      setFactsText(validation.normalized_text || factsText);
      const saved = await savePrologFacts({
        facts_text: validation.normalized_text || factsText,
        source_version_id: sourceVersionId || ""
      });
      setSaveRecord(saved.record);
      if (onPrologSaved) {
        onPrologSaved(saved.record);
      }
      setValidationMessage("Prolog 文件保存成功。");
    } catch (e) {
      setValidationErrors([`保存失败：${e.message}`]);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="prolog-page">
      <div className="button-row">
        <button type="button" onClick={onBack}>
          返回拓扑编辑页
        </button>
        <button type="button" onClick={handleGenerateDraft} disabled={disableButtons}>
          生成事实草稿
        </button>
        <button type="button" onClick={handleValidate} disabled={disableButtons}>
          校验事实
        </button>
        <button type="button" onClick={handleSaveProlog} disabled={disableButtons}>
          保存Prolog文件
        </button>
      </div>

      {status ? <div className="status info">{status}</div> : null}
      {warnings.length ? (
        <div className="status info">
          {warnings.map((item) => (
            <div key={item}>{item}</div>
          ))}
        </div>
      ) : null}

      <section>
        <h2>攻击入口候选（可多选）<span className="llm-score-tag">LLM SCORE</span></h2>
        <div className="checkbox-list">
          {attackEntries.map((entry) => (
            <label key={entry} className="checkbox-item">
              <input
                type="checkbox"
                checked={selectedEntries.includes(entry)}
                onChange={() => toggleSelection(selectedEntries, setSelectedEntries, entry)}
              />
              <span>{entry}</span>
            </label>
          ))}
        </div>
      </section>

      <section>
        <h2>攻击目标候选（可多选）</h2>
        <div className="checkbox-list">
          {attackGoals.map((goal) => (
            <label key={goal} className="checkbox-item">
              <input
                type="checkbox"
                checked={selectedGoals.includes(goal)}
                onChange={() => toggleSelection(selectedGoals, setSelectedGoals, goal)}
              />
              <span>{goal}</span>
            </label>
          ))}
        </div>
      </section>

      <section>
        <h2>自动识别的拓扑事实</h2>
        <textarea className="fact-readonly" value={topologyFacts.join("\n")} readOnly />
      </section>

      <section>
        <h2>漏洞事实编辑</h2>
        <div className="vulnerability-layout">
          <div className="vulnerability-panel">
            <div className="field-grid">
              <label>
                实体
                <select
                  value={manualVulnerability.entity}
                  onChange={(e) => handleEntityChange(e.target.value)}
                >
                  {topologyEntities.map((item) => (
                    <option key={item.entity} value={item.entity}>
                      {item.entity} ({item.label})
                    </option>
                  ))}
                </select>
              </label>
              <label>
                组件种类
                <select
                  value={manualVulnerability.component}
                  onChange={(e) => handleComponentChange(e.target.value)}
                >
                  {components.map((component) => (
                    <option key={component} value={component}>
                      {component}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                漏洞
                <select
                  value={manualVulnerability.vulnerabilityId}
                  onChange={(e) =>
                    setManualVulnerability({
                      ...manualVulnerability,
                      vulnerabilityId: e.target.value
                    })
                  }
                >
                  {componentVulnerabilities.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.vulnerability}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                可行性评分
                <input
                  type="number"
                  min="1"
                  max="99"
                  value={manualVulnerability.feasibility}
                  onChange={(e) =>
                    setManualVulnerability({
                      ...manualVulnerability,
                      feasibility: e.target.value
                    })
                  }
                />
                <small className="score-hint">01-03物理 | 04-06本地 | 07-08近场 | 09-10远程</small>
              </label>
              <label>
                影响评分
                <input
                  type="number"
                  min="1"
                  max="99"
                  value={manualVulnerability.impact}
                  onChange={(e) =>
                    setManualVulnerability({
                      ...manualVulnerability,
                      impact: e.target.value
                    })
                  }
                />
                <small className="score-hint">01-04可忽略 | 05-09中等 | 10-14重大 | 15-18严重</small>
              </label>
            </div>
            {selectedVulnerability ? (
              <div className="vulnerability-description">{selectedVulnerability.description}</div>
            ) : null}
            <button type="button" onClick={handleAddManualVulnerability}>
              添加漏洞事实
            </button>

            <div className="fact-list">
              {selectedVulnerabilityFacts.map((fact) => (
                <div className="fact-row" key={fact}>
                  <code>{fact}</code>
                  <button type="button" onClick={() => removeVulnerabilityFact(fact)}>
                    删除
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="vulnerability-panel">
            <div className="recommend-header">
              <div className="panel-title">模型推荐 <span className="llm-score-tag">LLM SCORE</span></div>
              <button
                type="button"
                onClick={handleRecommendVulnerabilities}
                disabled={disableButtons}
              >
                生成推荐
              </button>
            </div>
            {recommendingVulnerabilities ? (
              <div className="inline-loading">
                <span className="mini-spinner" />
                <span>漏洞推荐生成中...</span>
              </div>
            ) : null}
            {vulnerabilityWarnings.length ? (
              <div className="status info">
                {vulnerabilityWarnings.map((item) => (
                  <div key={item}>{item}</div>
                ))}
              </div>
            ) : null}
            <div className="fact-list">
              {recommendedVulnerabilityFacts.map((fact) => (
                <div className="fact-row" key={fact}>
                  <code>{fact}</code>
                  <button type="button" onClick={() => addVulnerabilityFact(fact)}>
                    采纳
                  </button>
                </div>
              ))}
              {!recommendedVulnerabilityFacts.length ? (
                <div className="empty-text">暂无推荐漏洞事实。</div>
              ) : null}
            </div>
          </div>
        </div>
      </section>

      <section>
        <h2>Prolog 事实可编辑区</h2>
        <textarea
          className="prolog-editor"
          value={factsText}
          onChange={(e) => setFactsText(e.target.value)}
          placeholder="点击“生成事实草稿”后可在这里修改，再保存。"
        />
      </section>

      {draftStats ? (
        <div className="save-info">
          <div>拓扑事实: {draftStats.topology}</div>
          <div>入口事实: {draftStats.entry}</div>
          <div>目标事实: {draftStats.goal}</div>
          <div>漏洞事实: {vulnerabilityFactCount}</div>
        </div>
      ) : null}

      {validationMessage ? <div className="status success">{validationMessage}</div> : null}
      {validationErrors.length ? (
        <div className="status error">
          {validationErrors.map((item) => (
            <div key={item}>{item}</div>
          ))}
        </div>
      ) : null}

      {saveRecord ? (
        <div className="save-info">
          <div>Prolog版本ID: {saveRecord.prolog_id}</div>
          <div>文件路径: {saveRecord.file_path}</div>
          <div>事实数量: {saveRecord.facts_count}</div>
          <div>时间: {new Date(saveRecord.created_at).toLocaleString()}</div>
        </div>
      ) : null}

      {draftLoading || initialGenerating ? (
        <div className="modal-mask">
          <div className="modal-card loading-card">
            <div className="spinner" />
            <h3>fact生成中</h3>
            <p>正在调用模型并生成攻击入口、攻击目标和事实草稿，请稍候...</p>
          </div>
        </div>
      ) : null}

      {showGeneratedConfirm ? (
        <div className="modal-mask">
          <div className="modal-card">
            <h3>已生成！</h3>
            <p>事实草稿已完成，你可以继续编辑、校验并保存。</p>
            <div className="button-row">
              <button type="button" onClick={() => setShowGeneratedConfirm(false)}>
                确认
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
