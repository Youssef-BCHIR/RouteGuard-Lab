// Helpers for the article generator (docx-js). Layout: A4, single column, IEEE-inspired.
const fs = require("fs");
const path = require("path");
const d = require("docx");
const {
  Paragraph, TextRun, ImageRun, Table, TableRow, TableCell, WidthType, BorderStyle, ShadingType,
  AlignmentType, HeadingLevel, Math: OMath, MathRun, MathFraction, MathSubScript, MathSuperScript,
  MathSubSuperScript, MathRadical, MathSum, VerticalAlignTable, TabStopType,
} = d;

const NAVY = "1F3A5F", SLATE = "5B6B7F", LIGHT = "E8EDF3", INK = "1B1F24";
const BODY = "Cambria", HEAD = "Calibri", MONO = "Consolas";
const TEXT_W = 9638;            // A4 21 cm - 2 x 2 cm margins, in DXA
const counters = { fig: 0, tab: 0, eq: 0 };
const labels = {};              // key -> number, for cross-references

// Inline markup: **bold**, *italic*, `code`, ^sup^, ~sub~
function runs(text, base = {}) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|\^[^^]+\^|~[^~]+~)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(new TextRun({ text: text.slice(last, m.index), ...base }));
    const s = m[0];
    if (s.startsWith("**")) out.push(new TextRun({ text: s.slice(2, -2), bold: true, ...base }));
    else if (s.startsWith("`")) out.push(new TextRun({ text: s.slice(1, -1), font: MONO, size: (base.size || 21) - 2, ...base, ...(base.font ? {} : { font: MONO }) }));
    else if (s.startsWith("^")) out.push(new TextRun({ text: s.slice(1, -1), superScript: true, ...base }));
    else if (s.startsWith("~")) out.push(new TextRun({ text: s.slice(1, -1), subScript: true, ...base }));
    else out.push(new TextRun({ text: s.slice(1, -1), italics: true, ...base }));
    last = m.index + s.length;
  }
  if (last < text.length) out.push(new TextRun({ text: text.slice(last), ...base }));
  return out;
}

// resolve {fig:key} {tab:key} {eq:key} references (labels must be defined before build: two-pass)
function refs(text) {
  return text.replace(/\{(fig|tab|eq):([\w-]+)\}/g, (_, k, key) => {
    const n = labels[`${k}:${key}`];
    if (n === undefined) throw new Error(`unknown label ${k}:${key}`);
    return k === "fig" ? `Fig. ${n}` : k === "tab" ? `Tableau ${n}` : `(${n})`;
  });
}

const P = (text, opts = {}) => new Paragraph({
  alignment: opts.align || AlignmentType.JUSTIFIED,
  spacing: { after: opts.after ?? 100, before: opts.before ?? 0, line: opts.line ?? 264 },
  indent: opts.indent, keepNext: opts.keepNext, keepLines: opts.keepLines,
  children: runs(refs(text), opts.run || {}),
});

const H1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(t)] });
const H2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(t)] });
const H3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(t)] });

const bullets = (items, ref = "bul") => items.map((t) => new Paragraph({
  numbering: { reference: ref, level: 0 }, alignment: AlignmentType.JUSTIFIED,
  spacing: { after: 50, line: 259 }, children: runs(refs(t)),
}));

function pngSize(file) {
  const b = fs.readFileSync(file);
  return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
}

function figure(dir, name, key, caption, widthFrac = 1.0) {
  counters.fig += 1; labels[`fig:${key}`] = counters.fig;
  const n = counters.fig;
  const file = path.join(dir, `${name}.png`);
  const { w, h } = pngSize(file);
  const wpx = Math.round(642 * widthFrac), hpx = Math.round((wpx * h) / w);
  return () => [
    new Paragraph({ alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 80, after: 40 },
      children: [new ImageRun({ type: "png", data: fs.readFileSync(file), transformation: { width: wpx, height: hpx },
        altText: { title: `Figure ${n}`, description: caption, name } })] }),
    new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 160 },
      children: [new TextRun({ text: `Fig. ${n}. `, bold: true, size: 18, font: HEAD, color: NAVY }),
        ...runs(refs(caption), { size: 18 })] }),
  ];
}

const border = { style: BorderStyle.SINGLE, size: 4, color: "B8C2CC" };
const borders = { top: border, bottom: border, left: border, right: border };

function table(key, caption, header, rows, widths, opts = {}) {
  counters.tab += 1; labels[`tab:${key}`] = counters.tab;
  const n = counters.tab;
  const total = widths.reduce((a, b) => a + b, 0);
  const fs_ = opts.size || 17;
  const mk = (cells, isHead, zebra) => new TableRow({
    tableHeader: isHead, cantSplit: true,
    children: cells.map((c, i) => new TableCell({
      borders, width: { size: widths[i], type: WidthType.DXA },
      shading: { fill: isHead ? NAVY : zebra ? "F5F7FA" : "FFFFFF", type: ShadingType.CLEAR, color: "auto" },
      margins: { top: 40, bottom: 40, left: 70, right: 70 }, verticalAlign: VerticalAlignTable.CENTER,
      children: String(c).split("\n").map((line) => new Paragraph({
        alignment: opts.align && opts.align[i] ? opts.align[i] : AlignmentType.LEFT, spacing: { after: 0, line: 240 },
        children: runs(line, { size: fs_, ...(isHead ? { bold: true, color: "FFFFFF", font: HEAD } : {}) }),
      })),
    })),
  });
  return () => [
    new Paragraph({ alignment: AlignmentType.LEFT, keepNext: true, spacing: { before: 120, after: 60 },
      children: [new TextRun({ text: `Tableau ${n}. `, bold: true, size: 18, font: HEAD, color: NAVY }),
        ...runs(refs(caption), { size: 18 })] }),
    new Table({ width: { size: total, type: WidthType.DXA }, columnWidths: widths,
      rows: [mk(header, true), ...rows.map((r, i) => mk(r, false, i % 2 === 1))] }),
    new Paragraph({ spacing: { after: 100 }, children: [] }),
  ];
}

// Display equation with right-aligned number, built from OMML children
function equation(key, children) {
  counters.eq += 1; labels[`eq:${key}`] = counters.eq;
  const n = counters.eq;
  return () => [new Paragraph({
    tabStops: [{ type: TabStopType.CENTER, position: TEXT_W / 2 }, { type: TabStopType.RIGHT, position: TEXT_W }],
    spacing: { before: 60, after: 100 }, keepLines: true,
    children: [new TextRun("\t"), new OMath({ children }), new TextRun(`\t(${n})`)],
  })];
}

// Multi-line display equation: number on the last line
function equationLines(key, lines) {
  counters.eq += 1; labels[`eq:${key}`] = counters.eq;
  const n = counters.eq;
  return () => lines.map((children, i) => new Paragraph({
    tabStops: [{ type: TabStopType.LEFT, position: 1400 }, { type: TabStopType.RIGHT, position: TEXT_W }],
    spacing: { before: i === 0 ? 60 : 0, after: i === lines.length - 1 ? 100 : 20 }, keepNext: i < lines.length - 1, keepLines: true,
    children: [new TextRun("	"), new OMath({ children }), ...(i === lines.length - 1 ? [new TextRun(`	(${n})`)] : [])],
  }));
}

const code = (lines) => lines.map((l, i) => new Paragraph({
  spacing: { after: 0, line: 228 }, shading: { fill: "F3F5F8", type: ShadingType.CLEAR, color: "auto" },
  indent: { left: 200, right: 200 }, keepLines: true, keepNext: i < lines.length - 1,
  children: [new TextRun({ text: l || " ", font: MONO, size: 16 })],
}));

const M = (t) => new MathRun(t);
const frac = (a, b) => new MathFraction({ numerator: a, denominator: b });
const sub = (a, b) => new MathSubScript({ children: a, subScript: b });
const sup = (a, b) => new MathSuperScript({ children: a, superScript: b });

module.exports = { d, runs, refs, P, H1, H2, H3, bullets, figure, table, equation, equationLines, code, M, frac, sub, sup,
  NAVY, SLATE, LIGHT, INK, BODY, HEAD, MONO, TEXT_W, labels, counters, MathRadical, MathSum, MathSubSuperScript };
