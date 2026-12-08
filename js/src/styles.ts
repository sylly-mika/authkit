export const windowStyles = `
.aksw {
  position: fixed;
  inset: 0;
  z-index: 2147483647;
  display: flex;
  box-sizing: border-box;
  overflow: auto;
  padding: 16px;
  background: rgb(15 23 42 / 0.6);
  -webkit-backdrop-filter: blur(24px);
  backdrop-filter: blur(24px);
}
@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px))) {
  .aksw {
    background: rgb(15 23 42);
  }
}
.aksw-panel {
  box-sizing: border-box;
  width: 100%;
  max-width: 24rem;
  margin: auto;
  padding: 24px;
  background: var(--aksw-surface, Canvas);
  color: var(--aksw-text, CanvasText);
  border: 1px solid var(--aksw-border, #6b7280);
  border-radius: var(--aksw-radius, 8px);
  font: 400 16px/1.5 system-ui, sans-serif;
  text-align: left;
}
.aksw-title {
  margin: 0 0 8px;
  font-size: 1.25rem;
  font-weight: 600;
  line-height: 1.3;
}
.aksw-text {
  margin: 0 0 16px;
}
.aksw-label {
  display: block;
  margin: 0 0 12px;
  font-weight: 600;
}
.aksw-input {
  display: block;
  box-sizing: border-box;
  width: 100%;
  min-height: 44px;
  margin-top: 4px;
  padding: 8px 10px;
  background: var(--aksw-surface, Canvas);
  color: var(--aksw-text, CanvasText);
  border: 1px solid var(--aksw-border, #6b7280);
  border-radius: var(--aksw-radius, 8px);
  font: inherit;
  font-weight: 400;
}
.aksw-error {
  margin: 0 0 12px;
  color: var(--aksw-danger, #b91c1c);
}
.aksw-submit,
.aksw-leave {
  display: block;
  box-sizing: border-box;
  width: 100%;
  min-height: 44px;
  padding: 8px 12px;
  border-radius: var(--aksw-radius, 8px);
  font: inherit;
  cursor: pointer;
}
.aksw-submit {
  background: var(--aksw-accent, #1d4ed8);
  color: var(--aksw-accent-text, #fff);
  border: 1px solid var(--aksw-accent, #1d4ed8);
  font-weight: 600;
}
.aksw-leave {
  margin-top: 8px;
  background: transparent;
  color: inherit;
  border: 0;
  text-decoration: underline;
}
.aksw-submit:disabled,
.aksw-leave:disabled {
  opacity: 0.6;
  cursor: default;
}
.aksw-input:focus-visible,
.aksw-submit:focus-visible,
.aksw-leave:focus-visible {
  outline: 2px solid var(--aksw-accent, #1d4ed8);
  outline-offset: 2px;
}
@media print {
  body > :not([data-authkit-window]) {
    display: none !important;
  }
}
`;
