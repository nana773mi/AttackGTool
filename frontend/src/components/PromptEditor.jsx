export default function PromptEditor({
  prompt,
  onPromptChange,
  onApplyPrompt,
  onSaveDirect,
  onSaveCurrent,
  disableActions
}) {
  return (
    <section>
      <h2>2) 直接使用或提示词修改</h2>
      <p className="hint">
        示例提示词：增加一个ECU节点并连接到CAN总线；添加蓝牙外设连接IVI。
      </p>
      <textarea
        className="prompt-input"
        placeholder="输入自然语言修改指令..."
        value={prompt}
        onChange={(e) => onPromptChange(e.target.value)}
      />
      <div className="button-row">
        <button type="button" onClick={onApplyPrompt} disabled={disableActions}>
          使用提示词修改
        </button>
        <button type="button" onClick={onSaveDirect} disabled={disableActions}>
          直接使用模板并保存
        </button>
        <button type="button" onClick={onSaveCurrent} disabled={disableActions}>
          保存当前拓扑
        </button>
      </div>
    </section>
  );
}
