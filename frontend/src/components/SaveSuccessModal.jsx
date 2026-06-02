export default function SaveSuccessModal({ open, onNext, onClose }) {
  if (!open) return null;

  return (
    <div className="modal-mask">
      <div className="modal-card">
        <h3>拓扑已保存！</h3>
        <p>你可以继续进入 Prolog 数据生成页面，或先退出。</p>
        <div className="button-row">
          <button type="button" onClick={onNext}>
            下一步
          </button>
          <button type="button" onClick={onClose}>
            退出
          </button>
        </div>
      </div>
    </div>
  );
}
