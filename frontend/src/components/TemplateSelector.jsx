export default function TemplateSelector({ templates, selectedTemplateId, onSelect }) {
  return (
    <section>
      <h2>1) 选择拓扑模板</h2>
      <div className="template-grid">
        {templates.map((template) => (
          <button
            key={template.id}
            className={template.id === selectedTemplateId ? "template-card active" : "template-card"}
            onClick={() => onSelect(template.id)}
            type="button"
          >
            <div className="template-title">{template.name}</div>
            <div className="template-desc">{template.description}</div>
          </button>
        ))}
      </div>
    </section>
  );
}
