// Zero-dependency CommonMark / GFM-subset Markdown -> email-safe inline-styled HTML + plain text compiler.
// Pure ES module.

const THEMES = {
  clean: {
    body: "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1b2430;line-height:1.58;font-size:15px;max-width:680px;margin:0 auto;padding:16px;",
    h: "color:#0f172a;margin:1.2em 0 0.5em;line-height:1.25;",
    p: "margin:0 0 0.95em;",
    code: "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#eef2f6;padding:2px 5px;border-radius:4px;font-size:90%;",
    pre: "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#f4f6f9;border:1px solid #d7dee8;padding:12px;border-radius:6px;overflow-x:auto;font-size:13px;line-height:1.45;",
    blockquote: "border-left:3px solid #3b82f6;margin:0.8em 0;padding:4px 12px;color:#475569;background:#f8fafc;",
    table: "border-collapse:collapse;width:100%;margin:0.9em 0;",
    cell: "border:1px solid #cbd5e1;padding:6px 10px;text-align:left;",
    a: "color:#2563eb;text-decoration:underline;",
    hr: "border:none;border-top:1px solid #cbd5e1;margin:1.4em 0;",
  },
  editorial: {
    body: "font-family:Georgia,'Times New Roman',serif;color:#1e1b18;line-height:1.68;font-size:16px;max-width:640px;margin:0 auto;padding:20px;",
    h: "font-family:Georgia,serif;color:#111;margin:1.3em 0 0.45em;font-weight:700;letter-spacing:-0.01em;",
    p: "margin:0 0 1.05em;",
    code: "font-family:ui-monospace,Menlo,monospace;background:#f2efe9;padding:1px 4px;font-size:88%;",
    pre: "font-family:ui-monospace,Menlo,monospace;background:#f5f2ec;border-left:3px solid #8b7355;padding:12px;font-size:13px;",
    blockquote: "border-left:2px solid #8b7355;margin:1em 0;padding:4px 14px;color:#52493f;font-style:italic;",
    table: "border-collapse:collapse;width:100%;margin:1em 0;",
    cell: "border-bottom:1px solid #d6cec2;padding:6px 8px;text-align:left;",
    a: "color:#7c2d12;text-decoration:underline;",
    hr: "border:none;border-top:1px solid #c9bfb0;margin:1.6em 0;",
  },
  terminal: {
    body: "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#d6e2f0;background:#0d131a;line-height:1.5;font-size:13px;max-width:740px;margin:0 auto;padding:18px;",
    h: "color:#7dd3fc;margin:1.2em 0 0.4em;border-bottom:1px dashed #2d3f54;padding-bottom:3px;",
    p: "margin:0 0 0.85em;",
    code: "background:#1b2634;color:#86efac;padding:1px 4px;border-radius:3px;",
    pre: "background:#090e14;border:1px solid #2d3f54;padding:12px;border-radius:4px;overflow-x:auto;color:#a5f3fc;",
    blockquote: "border-left:3px solid #22c55e;margin:0.8em 0;padding:4px 10px;color:#94a3b8;",
    table: "border-collapse:collapse;width:100%;margin:0.9em 0;",
    cell: "border:1px solid #2d3f54;padding:5px 8px;text-align:left;",
    a: "color:#38bdf8;text-decoration:underline;",
    hr: "border:none;border-top:1px dashed #334155;margin:1.2em 0;",
  },
  minimal: {
    body: "color:inherit;line-height:1.5;font-size:14px;",
    h: "margin:1em 0 0.4em;",
    p: "margin:0 0 0.8em;",
    code: "font-family:monospace;",
    pre: "font-family:monospace;padding:8px;border:1px solid #ccc;",
    blockquote: "border-left:2px solid #999;margin:0.6em 0;padding-left:10px;",
    table: "border-collapse:collapse;margin:0.8em 0;",
    cell: "border:1px solid #ccc;padding:4px 8px;",
    a: "text-decoration:underline;",
    hr: "border:none;border-top:1px solid #ccc;margin:1em 0;",
  },
};

function escHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function renderInline(text, th) {
  let s = escHtml(text);
  // Inline code first using placeholders so inner markers aren't re-parsed
  const codes = [];
  s = s.replace(/`([^`]+)`/g, (_, c) => {
    codes.push(`<code style="${th.code}">${c}</code>`);
    return `\x00CODE${codes.length - 1}\x00`;
  });
  // Images ![alt](url)
  s = s.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, (_, alt, url) => {
    const safe = /^(?:https?:|cid:|data:image\/)/i.test(url) ? url : "";
    return safe ? `<img alt="${alt}" src="${safe}" style="max-width:100%;height:auto">` : alt;
  });
  // Links [text](url)
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, url) => {
    const safe = /^(?:https?:|mailto:|cid:|tel:)/i.test(url) ? url : "#";
    return `<a href="${safe}" style="${th.a}">${label}</a>`;
  });
  // Bold + italic
  s = s.replace(/\*\*\*([^*]+)\*\*\*/g, "<strong><em>$1</em></strong>");
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/__([^_]+)__/g, "<strong>$1</strong>");
  s = s.replace(/\*([^*]+)\*/g, "<em>$1</em>");
  s = s.replace(/(^|\s)_([^_]+)_(?=\s|$|[.,;:!?])/g, "$1<em>$2</em>");
  s = s.replace(/~~([^~]+)~~/g, "<del>$1</del>");
  // Restore code placeholders
  s = s.replace(/\x00CODE(\d+)\x00/g, (_, i) => codes[Number(i)]);
  return s;
}

export function compileMarkdownEmail(markdown, theme = "clean") {
  const th = THEMES[theme] || THEMES.clean;
  const lines = String(markdown || "").replace(/\r\n|\r/g, "\n").split("\n");
  const html = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }

    // Fenced code block
    if (/^```/.test(line)) {
      const lang = line.slice(3).trim();
      const buf = [];
      i++;
      while (i < lines.length && !/^```/.test(lines[i])) { buf.push(lines[i]); i++; }
      i++; // closing ```
      html.push(`<pre style="${th.pre}"${lang ? ` data-lang="${escHtml(lang)}"` : ""}><code>${escHtml(buf.join("\n"))}</code></pre>`);
      continue;
    }

    // Horizontal rule
    if (/^(?:---|\*\*\*|___)\s*$/.test(line)) {
      html.push(`<hr style="${th.hr}">`);
      i++;
      continue;
    }

    // Headings
    const hm = line.match(/^(#{1,6})\s+(.+?)\s*#*$/);
    if (hm) {
      const lvl = hm[1].length;
      html.push(`<h${lvl} style="${th.h}">${renderInline(hm[2], th)}</h${lvl}>`);
      i++;
      continue;
    }

    // GFM Table
    if (line.includes("|") && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$/.test(lines[i + 1])) {
      const splitRow = r => r.trim().replace(/^\||\|$/g, "").split("|").map(c => c.trim());
      const head = splitRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim()) {
        rows.push(splitRow(lines[i]));
        i++;
      }
      const thead = `<tr>${head.map(c => `<th style="${th.cell}">${renderInline(c, th)}</th>`).join("")}</tr>`;
      const tbody = rows.map(r => `<tr>${r.map(c => `<td style="${th.cell}">${renderInline(c, th)}</td>`).join("")}</tr>`).join("");
      html.push(`<table style="${th.table}"><thead>${thead}</thead><tbody>${tbody}</tbody></table>`);
      continue;
    }

    // Blockquote
    if (/^>\s?/.test(line)) {
      const buf = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) {
        buf.push(lines[i].replace(/^>\s?/, ""));
        i++;
      }
      html.push(`<blockquote style="${th.blockquote}">${buf.map(l => renderInline(l, th)).join("<br>")}</blockquote>`);
      continue;
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(`<li>${renderInline(lines[i].replace(/^\s*[-*+]\s+/, ""), th)}</li>`);
        i++;
      }
      html.push(`<ul style="margin:0 0 0.9em;padding-left:1.5em;">${items.join("")}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(`<li>${renderInline(lines[i].replace(/^\s*\d+\.\s+/, ""), th)}</li>`);
        i++;
      }
      html.push(`<ol style="margin:0 0 0.9em;padding-left:1.5em;">${items.join("")}</ol>`);
      continue;
    }

    // Paragraph
    const pBuf = [];
    while (i < lines.length && lines[i].trim() && !/^(?:```|#{1,6}\s|>\s?|(?:---|\*\*\*|___)\s*$|\s*[-*+]\s+|\s*\d+\.\s+)/.test(lines[i])) {
      pBuf.push(lines[i]);
      i++;
    }
    html.push(`<p style="${th.p}">${pBuf.map(l => renderInline(l, th)).join("<br>")}</p>`);
  }

  return {
    html: `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body><div style="${th.body}">${html.join("\n")}</div></body></html>`,
    text: String(markdown || "").replace(/\r\n|\r/g, "\r\n"),
    theme: THEMES[theme] ? theme : "clean",
  };
}
