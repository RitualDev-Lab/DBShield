/**
 * Multi-page PDF-1.4 generator with exact byte-offset cross-reference (xref) table.
 * Replaces fixed-offset placeholders so standard PDF parsers/validators accept the output.
 */
function escapePdfString(line: string): string {
  // Sanitize non-ASCII to printable ASCII so WinAnsi / Courier streams maintain exact 1-byte lengths
  const ascii = line.replace(/[^\x20-\x7e]/g, "?");
  return ascii.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function buildPageStream(pageLines: string[]): string {
  const cmds = ["BT", "/F1 9 Tf", "40 756 Td", "13 TL"];
  for (const l of pageLines) {
    cmds.push(`(${escapePdfString(l)}) Tj T*`);
  }
  cmds.push("ET");
  return `${cmds.join("\n")}\n`;
}

export function buildValidPdf14(textContent: string, linesPerPage = 48): string {
  const rawLines = textContent.split(/\r?\n/);
  const pages: string[][] = [];
  for (let i = 0; i < rawLines.length; i += linesPerPage) {
    pages.push(rawLines.slice(i, i + linesPerPage));
  }
  if (pages.length === 0) pages.push([""]);

  // Object allocation:
  // 1 = Catalog
  // 2 = Pages
  // 3 = Font (Courier)
  // For each page i: Page object = 4 + i*2, Content stream = 5 + i*2
  const fontObjId = 3;
  const pageObjIds: number[] = [];
  const objects: Array<{ id: number; body: string }> = [];

  for (let i = 0; i < pages.length; i++) {
    pageObjIds.push(4 + i * 2);
  }

  objects.push({
    id: 1,
    body: "<< /Type /Catalog /Pages 2 0 R >>",
  });
  objects.push({
    id: 2,
    body: `<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageObjIds.length} >>`,
  });
  objects.push({
    id: fontObjId,
    body: "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
  });

  for (let i = 0; i < pages.length; i++) {
    const pageId = 4 + i * 2;
    const contentId = 5 + i * 2;
    const stream = buildPageStream(pages[i]);
    const byteLen = Buffer.byteLength(stream, "utf8");
    objects.push({
      id: pageId,
      body: `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents ${contentId} 0 R /Resources << /Font << /F1 ${fontObjId} 0 R >> >> >>`,
    });
    objects.push({
      id: contentId,
      body: `<< /Length ${byteLen} >>\nstream\n${stream}endstream`,
    });
  }

  const parts: string[] = ["%PDF-1.4\n"];
  let byteCursor = Buffer.byteLength(parts[0], "utf8");
  const offsets: number[] = [0];

  for (const obj of objects) {
    offsets[obj.id] = byteCursor;
    const serialized = `${obj.id} 0 obj\n${obj.body}\nendobj\n`;
    parts.push(serialized);
    byteCursor += Buffer.byteLength(serialized, "utf8");
  }

  const xrefStart = byteCursor;
  const maxObjId = objects.length;
  const xrefLines = [`xref\n0 ${maxObjId + 1}\n0000000000 65535 f \n`];
  for (let id = 1; id <= maxObjId; id++) {
    xrefLines.push(`${String(offsets[id]).padStart(10, "0")} 00000 n \n`);
  }
  xrefLines.push(
    `trailer\n<< /Size ${maxObjId + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`,
  );

  return parts.join("") + xrefLines.join("");
}
