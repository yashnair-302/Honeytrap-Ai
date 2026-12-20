import * as monaco from 'monaco-editor/editor/editor.api';
import 'monaco-editor/editor/contrib/diffEditorBreadcrumbs/browser/contribution';
import 'monaco-editor/languages/definitions/javascript/register';
import 'monaco-editor/languages/definitions/python/register';
import { useEffect, useRef } from 'react';

self.MonacoEnvironment = { getWorker: () => new Worker(new URL('monaco-editor/editor/editor.worker', import.meta.url), { type: 'module' }) };
monaco.editor.defineTheme('honeytrap', {
  base: 'vs-dark',
  inherit: true,
  rules: [],
  colors: {
    'editor.background': '#131b29',
    'editorGutter.background': '#131b29',
    'editorLineNumber.foreground': '#7f8ca3',
    'diffEditor.insertedTextBackground': '#55c99533',
    'diffEditor.removedTextBackground': '#ff7a6b33',
    'diffEditor.insertedLineBackground': '#55c9951f',
    'diffEditor.removedLineBackground': '#ff7a6b1f',
    'editor.lineHighlightBackground': '#f5b30126',
  },
});

const OPTIONS = {
  theme: 'honeytrap',
  readOnly: true,
  domReadOnly: true,
  automaticLayout: true,
  minimap: { enabled: false },
  scrollBeyondLastLine: false,
  fontFamily: "'IBM Plex Mono', monospace",
  fontSize: 13,
  lineHeight: 21,
  renderOverviewRuler: false,
  scrollbar: { alwaysConsumeMouseWheel: false },
  contextmenu: false,
  renderLineHighlight: 'none',
};
const languageOf = (file) => (file?.endsWith('.py') ? 'python' : 'javascript');
const heightOf = (text, extra = 2) => Math.min(560, Math.max(160, (text.split('\n').length + extra) * 21));

/** Both versions of the file, side by side. On a narrow screen the editor stacks them by itself. */
export function CodeDiff({ before, after, file }) {
  const host = useRef(null);
  useEffect(() => {
    const language = languageOf(file);
    const models = { original: monaco.editor.createModel(before, language), modified: monaco.editor.createModel(after, language) };
    const editor = monaco.editor.createDiffEditor(host.current, { ...OPTIONS, renderSideBySide: true, useInlineViewWhenSpaceIsLimited: true });
    editor.setModel(models);
    return () => {
      editor.dispose();
      models.original.dispose();
      models.modified.dispose();
    };
  }, [before, after, file]);
  return <div ref={host} style={{ height: heightOf(after) }} aria-label={`Original and patched ${file}`} role="region" />;
}

export function CodeView({ code, file, firstLine = 1, marked = [] }) {
  const host = useRef(null);
  const key = marked.join();
  useEffect(() => {
    const model = monaco.editor.createModel(code, languageOf(file));
    const editor = monaco.editor.create(host.current, { ...OPTIONS, model, lineNumbers: (n) => String(n + firstLine - 1) });
    const lines = key ? key.split(',').map(Number) : [];
    editor.createDecorationsCollection(lines.map((n) => ({ range: new monaco.Range(n - firstLine + 1, 1, n - firstLine + 1, 1), options: { isWholeLine: true, className: 'marked-line' } })));
    return () => {
      editor.dispose();
      model.dispose();
    };
  }, [code, file, firstLine, key]);
  return <div ref={host} style={{ height: heightOf(code, 1) }} aria-label={`Source of ${file}`} role="region" />;
}
