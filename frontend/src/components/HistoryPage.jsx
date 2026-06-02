import { useEffect, useState } from "react";
import { fetchHistory, resolveApiFileUrl } from "../api";

export default function HistoryPage({ onBack }) {
  const [records, setRecords] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    async function loadHistory() {
      setLoading(true);
      setError("");
      try {
        const data = await fetchHistory();
        setRecords(data.records || []);
      } catch (e) {
        setError(`历史记录加载失败：${e.message}`);
      } finally {
        setLoading(false);
      }
    }
    loadHistory();
  }, []);

  return (
    <div className="attackgraph-page">
      <div className="button-row">
        <button type="button" onClick={onBack}>
          返回拓扑编辑
        </button>
      </div>

      <section className="attackgraph-stage">
        <div className="attackgraph-toolbar">
          <div>
            <h2>历史记录</h2>
            <p>按拓扑版本聚合展示对应的 Prolog、攻击图和风险评估报告。</p>
          </div>
        </div>

        {loading ? <div className="status info">历史记录加载中...</div> : null}
        {error ? <div className="status error">{error}</div> : null}
        {!loading && !records.length ? <div className="empty-graph">暂无历史记录。</div> : null}

        <div className="history-list">
          {records.map((item) => {
            const topology = item.topology || {};
            const prolog = item.prolog || {};
            const attackGraph = item.attack_graph || {};
            const report = item.report || {};
            return (
              <section className="save-info" key={item.version_id}>
                <div>项目: {item.template_name || item.project_id}</div>
                <div>拓扑版本ID: {item.version_id}</div>
                <div>创建时间: {topology.created_at ? new Date(topology.created_at).toLocaleString() : "-"}</div>
                <div>拓扑文件: {topology.file_path || "-"}</div>
                <div>Prolog: {prolog.file_path || "未生成"}</div>
                <div>攻击图: {attackGraph.png_file_path || "未生成"}</div>
                <div>报告: {report.report_file_path || "未生成"}</div>
                <div className="button-row">
                  {attackGraph.png_url ? (
                    <a className="link-button" href={resolveApiFileUrl(attackGraph.png_url)} target="_blank" rel="noreferrer">
                      查看攻击图
                    </a>
                  ) : null}
                  {attackGraph.dot_url ? (
                    <a className="link-button" href={resolveApiFileUrl(attackGraph.dot_url)} target="_blank" rel="noreferrer">
                      打开 DOT
                    </a>
                  ) : null}
                  {report.report_url ? (
                    <a className="link-button" href={resolveApiFileUrl(report.report_url)} download={report.report_file_name || true}>
                      下载报告
                    </a>
                  ) : null}
                </div>
              </section>
            );
          })}
        </div>
      </section>
    </div>
  );
}
