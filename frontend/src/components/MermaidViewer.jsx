import { useEffect, useState } from "react";
import mermaid from "mermaid";

mermaid.initialize({
  startOnLoad: false,
  securityLevel: "loose",
  theme: "default"
});

export default function MermaidViewer({ mermaidText }) {
  const [svg, setSvg] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;

    async function renderMermaid() {
      if (!mermaidText.trim()) {
        setSvg("");
        return;
      }

      try {
        const id = `mermaid-${Date.now()}`;
        const result = await mermaid.render(id, mermaidText);
        if (!cancelled) {
          setSvg(result.svg);
          setError("");
        }
      } catch (e) {
        if (!cancelled) {
          setError(`Mermaid 渲染失败: ${e.message}`);
        }
      }
    }

    renderMermaid();
    return () => {
      cancelled = true;
    };
  }, [mermaidText]);

  if (error) {
    return <div className="error-block">{error}</div>;
  }

  return <div className="mermaid-viewer" dangerouslySetInnerHTML={{ __html: svg }} />;
}
