import { useMemo, useState } from "react";
import { generateAttackGraph, generateAttackGraphReport, resolveApiFileUrl } from "../api";

export default function AttackGraphPage({ prologRecord, onBackToProlog, onBackToTopology }) {
  const [generating, setGenerating] = useState(false);
  const [reportGenerating, setReportGenerating] = useState(false);
  const [record, setRecord] = useState(null);
  const [error, setError] = useState("");
  const [reportError, setReportError] = useState("");

  const imageUrl = useMemo(() => {
    if (!record?.png_url) return "";
    return `${resolveApiFileUrl(record.png_url)}?t=${record.attack_graph_id}`;
  }, [record]);

  const dotUrl = useMemo(() => {
    if (!record?.dot_url) return "";
    return resolveApiFileUrl(record.dot_url);
  }, [record]);

  const reportUrl = useMemo(() => {
    if (!record?.report_url) return "";
    return resolveApiFileUrl(record.report_url);
  }, [record]);

  const shapleyRanking = useMemo(() => {
    const results = record?.shapley_results;
    if (!results || Object.keys(results).length === 0) return [];
    return Object.entries(results).map(([label, value], index) => ({
      rank: index + 1,
      label,
      value
    }));
  }, [record]);

  async function handleGenerateAttackGraph() {
    if (!prologRecord?.file_path) {
      setError("缺少 Prolog 文件路径，无法生成攻击图。");
      return;
    }

    setGenerating(true);
    setError("");
    setReportError("");
    setRecord(null);
    try {
      const result = await generateAttackGraph({
        prolog_file_path: prologRecord.file_path,
        prolog_id: prologRecord.prolog_id || ""
      });
      setRecord(result.record);
    } catch (e) {
      setError(`攻击图生成失败：${e.message}`);
    } finally {
      setGenerating(false);
    }
  }

  async function handleGenerateReport() {
    if (!record?.attack_graph_id || !record?.raw_dot_file_name) {
      setReportError("请先生成攻击图，再生成风险评估报告。");
      return;
    }

    setReportGenerating(true);
    setReportError("");
    try {
      const result = await generateAttackGraphReport({
        attack_graph_id: record.attack_graph_id,
        raw_dot_file_name: record.raw_dot_file_name
      });
      setRecord((current) => ({
        ...current,
        ...result.record
      }));
    } catch (e) {
      setReportError(`风险评估报告生成失败：${e.message}`);
    } finally {
      setReportGenerating(false);
    }
  }

  return (
    <div className="attackgraph-page">
      <div className="button-row">
        <button type="button" onClick={onBackToProlog}>
          返回 Prolog 编辑
        </button>
        <button type="button" onClick={onBackToTopology}>
          返回拓扑编辑
        </button>
        <button type="button" onClick={handleGenerateAttackGraph} disabled={generating || reportGenerating}>
          生成攻击图
        </button>
        <button
          type="button"
          onClick={handleGenerateReport}
          disabled={!record || generating || reportGenerating}
        >
          {reportGenerating ? "报告生成中" : "生成风险评估报告"}
        </button>
      </div>

      <section className="attackgraph-summary">
        <h2>攻击图输入</h2>
        {prologRecord ? (
          <div className="save-info">
            <div>Prolog版本ID: {prologRecord.prolog_id}</div>
            <div>输入文件: {prologRecord.file_path}</div>
            <div>事实数量: {prologRecord.facts_count}</div>
          </div>
        ) : (
          <div className="status error">尚未找到已保存的 Prolog 文件。</div>
        )}
      </section>

      <section className="attackgraph-stage">
        <div className="attackgraph-toolbar">
          <div>
            <h2>攻击图可视化</h2>
            <p>漏洞节点按 Shapley 值从高到低在右侧排名</p>
          </div>
          {dotUrl ? (
            <a className="link-button" href={dotUrl} target="_blank" rel="noreferrer">
              打开 DOT 文件
            </a>
          ) : null}
          {reportUrl ? (
            <a className="link-button" href={reportUrl} download={record.report_file_name || true}>
              下载风险评估报告 (.md)
            </a>
          ) : null}
        </div>

        <div className="legend-row">
          <span className="legend-item legend-entry">攻击入口</span>
          <span className="legend-item legend-rule">推理规则</span>
          <span className="legend-item legend-condition">条件事实</span>
          <span className="legend-item legend-vulnerability">漏洞事实</span>
          <span className="legend-item legend-goal">攻击目标</span>
        </div>

        {generating ? (
          <div className="attackgraph-loading">
            <div className="spinner" />
            <h3>攻击图生成中</h3>
            <p>正在调用 Docker 镜像执行推理，并渲染 DOT/PNG 文件。</p>
          </div>
        ) : null}

        {reportGenerating ? (
          <div className="attackgraph-loading">
            <div className="spinner" />
            <h3>风险评估报告生成中</h3>
            <p>正在基于攻击图 DOT 文件计算 Shapley、Minimax，并生成 Markdown 报告。</p>
          </div>
        ) : null}

        {error ? <div className="status error">{error}</div> : null}
        {reportError ? <div className="status error">{reportError}</div> : null}

        {imageUrl ? (
          <div className="attackgraph-display-row">
            <div className="attackgraph-image-wrap">
              <img className="attackgraph-image" src={imageUrl} alt="Attack graph" />
            </div>
            {shapleyRanking.length > 0 ? (
              <div className="shapley-panel">
                <h3>漏洞节点危害排名 (Shapley)</h3>
                <div className="shapley-list">
                  {shapleyRanking.map((item) => (
                    <div key={item.rank} className="shapley-row">
                      <span className="shapley-rank">#{item.rank}</span>
                      <span className="shapley-label" title={item.label}>{item.label}</span>
                      <span className="shapley-value">{item.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        ) : !generating ? (
          <div className="empty-graph">
            点击"生成攻击图"后，这里会显示生成的攻击图 PNG。
          </div>
        ) : null}
      </section>

      {record ? (
        <section className="save-info">
          <div>攻击图ID: {record.attack_graph_id}</div>
          <div>PNG路径: {record.png_file_path}</div>
          <div>DOT路径: {record.styled_dot_file_path}</div>
          {record.report_file_path ? <div>报告路径: {record.report_file_path}</div> : null}
          <div>生成时间: {new Date(record.created_at).toLocaleString()}</div>
        </section>
      ) : null}
    </div>
  );
}
