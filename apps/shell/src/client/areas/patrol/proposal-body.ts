export type Inline = { kind: "text"; text: string } | { kind: "link"; text: string; href: string };
export type Block = { kind: "paragraph"; inline: Inline[] } | { kind: "list"; items: Inline[][] };
export type Section = { title: string; blocks: Block[] };

function inline(text: string): Inline[] {
  const parts: Inline[] = [];
  const append = (value: string) => {
    const clean = value.replaceAll("`", "");
    if (!clean) return;
    const last = parts.at(-1);
    if (last?.kind === "text") last.text += clean;
    else parts.push({ kind: "text", text: clean });
  };
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf("[", pos);
    if (start < 0) {
      append(text.slice(pos));
      break;
    }
    const labelEnd = text.indexOf("](", start + 1);
    if (labelEnd < 0 || (start > 0 && text[start - 1] === "!")) {
      append(text.slice(pos, start + 1));
      pos = start + 1;
      continue;
    }
    let depth = 1;
    let end = labelEnd + 2;
    while (end < text.length && depth > 0) {
      if (text[end] === "(") depth++;
      else if (text[end] === ")") depth--;
      end++;
    }
    if (depth !== 0) {
      append(text.slice(pos));
      break;
    }
    append(text.slice(pos, start));
    const label = text.slice(start + 1, labelEnd).replaceAll("`", "");
    const href = text.slice(labelEnd + 2, end - 1);
    if (href.startsWith("https://")) parts.push({ kind: "link", text: label, href });
    else append(label);
    pos = end;
  }
  return parts;
}

export function parseProposalBody(markdown: string): Section[] {
  if (!markdown.trim()) return [];
  const sections: Section[] = [];
  let section: Section | undefined;
  let paragraph: string[] = [];
  let items: Inline[][] = [];
  const current = (): Section => {
    if (!section) {
      section = { title: "", blocks: [] };
      sections.push(section);
    }
    return section;
  };
  const flush = () => {
    if (paragraph.length) current().blocks.push({ kind: "paragraph", inline: inline(paragraph.join("\n")) });
    if (items.length) current().blocks.push({ kind: "list", items });
    paragraph = [];
    items = [];
  };
  for (const line of markdown.replaceAll("\r\n", "\n").split("\n")) {
    if (line.startsWith("## ")) {
      flush();
      section = { title: line.slice(3).trim(), blocks: [] };
      sections.push(section);
    } else if (!line.trim()) flush();
    else if (line.startsWith("- ")) {
      if (paragraph.length) flush();
      items.push(inline(line.slice(2)));
    } else {
      if (items.length) flush();
      paragraph.push(line);
    }
  }
  flush();
  return sections;
}
