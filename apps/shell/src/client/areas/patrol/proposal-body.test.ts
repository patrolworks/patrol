import { expect, test } from "bun:test";
import { parseProposalBody } from "./proposal-body.ts";

test("parses sections, lists and HTTPS evidence", () => {
  const sections = parseProposalBody(
    "## Problem\nBroken\n\n## Proposed change\nFix it\n\n## Acceptance criteria\n- one\n- two\n\n## Evidence\n[file](https://github.com/o/r/blob/abc/shop.py#L41)\n\n## Size and risk\nSmall",
  );
  expect(sections).toHaveLength(5);
  expect(sections[2]?.blocks).toEqual([
    { kind: "list", items: [[{ kind: "text", text: "one" }], [{ kind: "text", text: "two" }]] },
  ]);
  expect(sections[3]?.blocks).toEqual([
    {
      kind: "paragraph",
      inline: [{ kind: "link", text: "file", href: "https://github.com/o/r/blob/abc/shop.py#L41" }],
    },
  ]);
});

test("treats HTML and unsafe links as plain text", () => {
  expect(
    parseProposalBody("<script>alert(1)</script>\n<img src=x onerror=y>\n\n[x](javascript:alert(1)) [x](http://a.b)"),
  ).toEqual([
    {
      title: "",
      blocks: [
        { kind: "paragraph", inline: [{ kind: "text", text: "<script>alert(1)</script>\n<img src=x onerror=y>" }] },
        { kind: "paragraph", inline: [{ kind: "text", text: "x x" }] },
      ],
    },
  ]);
  expect(parseProposalBody("")).toEqual([]);
});

test("handles images, malformed links, balanced parens, backticks, leading text, and CRLF", () => {
  const input = [
    "Intro before heading with `inline_code`.",
    "",
    "## Details",
    "- Image ![alt](https://example.com/a.png) stays text",
    "- Balanced [wiki](https://en.wikipedia.org/wiki/Foo_(bar)) and [`code`](https://example.com/b)",
    "- Unclosed [broken](https://example.com",
  ].join("\r\n");
  expect(parseProposalBody(input)).toEqual([
    {
      title: "",
      blocks: [{ kind: "paragraph", inline: [{ kind: "text", text: "Intro before heading with inline_code." }] }],
    },
    {
      title: "Details",
      blocks: [
        {
          kind: "list",
          items: [
            [{ kind: "text", text: "Image ![alt](https://example.com/a.png) stays text" }],
            [
              { kind: "text", text: "Balanced " },
              { kind: "link", text: "wiki", href: "https://en.wikipedia.org/wiki/Foo_(bar)" },
              { kind: "text", text: " and " },
              { kind: "link", text: "code", href: "https://example.com/b" },
            ],
            [{ kind: "text", text: "Unclosed [broken](https://example.com" }],
          ],
        },
      ],
    },
  ]);
});
