import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { AppView } from "./app.tsx";
import type { Area } from "./areas/types.ts";

const areas: Area[] = [
  {
    id: "sample",
    backend: "omnipatrol",
    title: "sample.title",
    description: "sample.description",
    order: 1,
    nav: [{ label: "sample.nav", path: "/sample", order: 1 }],
    routes: [{ path: "/sample", load: async () => ({ default: () => null }) }],
    messages: {
      en: { "sample.title": "Sample", "sample.description": "Sample things", "sample.nav": "Sample area" },
      "pt-BR": { "sample.title": "Exemplo", "sample.description": "Coisas de exemplo", "sample.nav": "Área exemplo" },
    },
  },
];
test("the first band has one link per installed module, and none for a module that is not there", () => {
  const html = renderToStaticMarkup(
    <AppView
      areas={areas}
      modules={[{ id: "omnipatrol", installed: true, healthy: true, version: "1234567" }]}
      path="/"
      locale="en"
      onLogout={() => {}}
    />,
  );
  expect(bandOne(html)).toContain("Sample");
  // Installed but down: the module is still named, with the dot that says so, and no tab of its own.
  const down = renderToStaticMarkup(
    <AppView
      areas={areas}
      modules={[{ id: "omnipatrol", installed: true, healthy: false, version: "1234567" }]}
      path="/"
      locale="en"
      onLogout={() => {}}
    />,
  );
  expect(bandOne(down)).toContain("Sample");
  expect(bandOne(down)).toContain("dot down");
  expect(bandTwo(down)).not.toContain("Sample area");
  // Not installed at all: nothing anywhere.
  const absent = renderToStaticMarkup(<AppView areas={areas} modules={[]} path="/" locale="en" onLogout={() => {}} />);
  expect(bandOne(absent)).not.toContain("Sample");
  expect(absent).not.toContain(">Sample<");
});
test("a direct route for an inactive module shows the unavailable screen", () => {
  const html = renderToStaticMarkup(
    <AppView areas={areas} modules={[]} path="/sample" locale="en" onLogout={() => {}} />,
  );
  expect(html).toContain("Module not installed");
});

test("a route with parameters opens its screen for an active module and is unavailable otherwise", () => {
  const withParams: Area[] = [
    { ...(areas[0] as Area), routes: [{ path: "/sample/:id", load: async () => ({ default: () => null }) }] },
  ];
  const active = [{ id: "omnipatrol", installed: true, healthy: true, version: "1234567" }];
  expect(
    renderToStaticMarkup(
      <AppView areas={withParams} modules={active} path="/sample/a%2Fb" locale="en" onLogout={() => {}} />,
    ),
  ).not.toContain("Module not installed");
  expect(
    renderToStaticMarkup(
      <AppView areas={withParams} modules={[]} path="/sample/a%2Fb" locale="en" onLogout={() => {}} />,
    ),
  ).toContain("Module not installed");
});

test("home explains when no modules are installed", () => {
  for (const [locale, expected] of [
    ["en", "No modules installed"],
    ["pt-BR", "Nenhum módulo instalado"],
  ] as const) {
    const html = renderToStaticMarkup(
      <AppView areas={areas} modules={[]} path="/" locale={locale} onLogout={() => {}} />,
    );
    expect(html).toContain(expected);
  }
});

const none = async () => ({ default: () => null });
const two: Area[] = [
  {
    id: "alpha",
    backend: "omnipatrol",
    title: "alpha.title",
    description: "alpha.description",
    order: 2,
    // Entry orders are only meaningful inside a module: these would interleave with the other module's if sorted together.
    nav: [
      { label: "alpha.first", path: "/alpha", order: 10, hint: "alpha.firstHint" },
      { label: "alpha.second", path: "/alpha/second", order: 30 },
    ],
    routes: [
      { path: "/alpha", load: none },
      { path: "/alpha/second", load: none },
    ],
    messages: {
      en: {
        "alpha.title": "Alpha",
        "alpha.description": "Alpha work",
        "alpha.first": "A-one",
        "alpha.firstHint": "The first screen of alpha",
        "alpha.second": "A-two",
      },
      "pt-BR": {
        "alpha.title": "Alfa",
        "alpha.description": "Trabalho alfa",
        "alpha.first": "A-um",
        "alpha.firstHint": "A primeira tela do alfa",
        "alpha.second": "A-dois",
      },
    },
  },
  {
    id: "beta",
    backend: "tracepatrol",
    title: "beta.title",
    description: "beta.description",
    order: 1,
    nav: [
      { label: "beta.first", path: "/beta", order: 20 },
      { label: "beta.second", path: "/beta/second", order: 25 },
    ],
    routes: [
      { path: "/beta", load: none },
      { path: "/beta/second", load: none },
    ],
    messages: {
      en: { "beta.title": "Beta", "beta.description": "Beta work", "beta.first": "B-one", "beta.second": "B-two" },
      "pt-BR": {
        "beta.title": "Beta",
        "beta.description": "Trabalho beta",
        "beta.first": "B-um",
        "beta.second": "B-dois",
      },
    },
  },
];
const both = [
  { id: "omnipatrol", installed: true, healthy: true, version: "aaaaaaa" },
  { id: "tracepatrol", installed: true, healthy: true, version: "bbbbbbb" },
];
const render = (path: string, modules = both) =>
  renderToStaticMarkup(<AppView areas={two} modules={modules} path={path} locale="en" onLogout={() => {}} />);
/** The two bands of the shell, as a person sees them. */
const bandOne = (html: string) =>
  html.slice(html.indexOf('<header class="modulebar"'), html.indexOf('<div class="sectionbar"'));
const bandTwo = (html: string) => html.slice(html.indexOf('<div class="sectionbar"'), html.indexOf("<main"));
const mainOf = (html: string) => html.slice(html.indexOf("<main"));

test("there is no sidebar: the navigation is the two bands", () => {
  const html = render("/alpha");
  expect(html).not.toContain("<aside");
  expect(html).not.toContain("sidebar");
  // The content uses the whole width: nothing reserves a column for a menu.
  expect(bandOne(html).length).toBeGreaterThan(0);
});

test("the first band follows the module order, marks the module you are in, and nothing else", () => {
  const one = bandOne(render("/alpha/second"));
  // Beta is order 1, Alpha order 2: the band follows `Area.order`, not the order the areas were given.
  expect(one.indexOf("Beta") < one.indexOf("Alpha")).toBe(true);
  expect(one.match(/aria-current="page"/g)?.length).toBe(1);
  expect(one).toMatch(/aria-current="page"[^>]*>.*Alpha/s);
  // A screen below an entry keeps its module marked.
  expect(bandOne(render("/alpha/second/cards/1"))).toMatch(/aria-current="page"[^>]*>.*Alpha/s);
  // Home belongs to no module: nothing is current there.
  expect(bandOne(render("/"))).not.toContain('aria-current="page"');
});

test("the second band has the entries of the module you are in, and of no other", () => {
  const two = bandTwo(render("/alpha/second"));
  expect(two).toContain("A-one");
  expect(two).toContain("A-two");
  expect(two).not.toContain("B-one");
  expect(two.match(/aria-current="page"/g)?.length).toBe(1);
  expect(two).toMatch(/aria-current="page"[^>]*>A-two</);
  // Only the entries of the band are tabs: the hint is a tooltip, not a line of text.
  expect(two).toContain('title="The first screen of alpha"');
  expect(two).not.toContain(">The first screen of alpha<");
  // Home has no tabs.
  expect(bandTwo(render("/"))).not.toContain("A-one");
});

test("the first band carries the health of each module, and the user with the way out", () => {
  const down = [
    { id: "omnipatrol", installed: true, healthy: true, version: "aaaaaaa" },
    { id: "tracepatrol", installed: true, healthy: false, version: "bbbbbbb", reason: "unavailable" },
  ];
  const one = bandOne(render("/alpha", down));
  // The top says something only when something is wrong, and says it in words.
  expect(one).toContain("Not responding");
  expect(one).not.toContain('class="dot"');
  expect(one).not.toContain("Responding<");
  expect(one).toContain("Sign out");
});

test("home shows each module with what it does, its version and one way in", () => {
  const home = mainOf(render("/"));
  for (const text of ["Alpha", "Alpha work", "aaaaaaa", "Beta", "Beta work", "bbbbbbb", "Open"])
    expect(home).toContain(text);
  expect(home).toContain('href="/beta"');
  // The list of links of each module is gone: the second band is where the entries live now.
  expect(home).not.toContain("A-two");
});

test("an installed module that does not answer is on home as unavailable, with no way in", () => {
  const down = [
    { id: "omnipatrol", installed: true, healthy: true, version: "aaaaaaa" },
    { id: "tracepatrol", installed: true, healthy: false, version: "bbbbbbb", reason: "unavailable" },
  ];
  const html = render("/", down);
  const home = mainOf(html);
  expect(home).toContain("Beta");
  expect(home).toContain("Installed but not responding");
  expect(home).not.toContain('href="/beta');
  // Its tabs are not offered either: there is nothing to open there.
  expect(bandTwo(html)).not.toContain("B-one");
});

test("below 760 px the modules are a selector, with one option per installed module", () => {
  const html = render("/alpha");
  const one = bandOne(html);
  // The selector is in the document with every installed module, its first screen, and no module that is not there.
  expect(one).toContain("<select");
  expect(one).toMatch(/<option value="alpha"/);
  expect(one).toMatch(/<option value="beta"/);
  // A module that does not answer cannot be chosen.
  const down = [
    { id: "omnipatrol", installed: true, healthy: true, version: "aaaaaaa" },
    { id: "tracepatrol", installed: true, healthy: false, version: "bbbbbbb", reason: "unavailable" },
  ];
  expect(bandOne(render("/alpha", down))).toMatch(/<option value="beta"[^>]*disabled/);
  const absent = [
    { id: "omnipatrol", installed: true, healthy: true, version: "aaaaaaa" },
    { id: "tracepatrol", installed: false, healthy: false, version: "bbbbbbb" },
  ];
  expect(bandOne(render("/alpha", absent))).not.toMatch(/<option value="beta"/);
});

test("the second band exists only when the module has more than one destination, and never on Home", () => {
  const one: Area[] = [
    {
      id: "solo",
      backend: "contextpatrol",
      title: "solo.title",
      description: "solo.description",
      order: 1,
      nav: [{ label: "solo.only", path: "/solo", order: 1 }],
      routes: [{ path: "/solo", load: none }],
      messages: { en: { "solo.title": "Solo", "solo.description": "One screen", "solo.only": "Solo" }, "pt-BR": {} },
    },
  ];
  const modules = [{ id: "contextpatrol", installed: true, healthy: true, version: "ccccccc" }];
  const at = (path: string) =>
    renderToStaticMarkup(<AppView areas={one} modules={modules} path={path} locale="en" onLogout={() => {}} />);
  // One destination: no tabs, and no empty bar either.
  expect(at("/solo")).not.toContain('class="sectionbar"');
  // Home: nothing to switch between.
  expect(at("/")).not.toContain('class="sectionbar"');
  // Two destinations: the band is there with its tabs.
  expect(render("/alpha")).toContain('class="sectionbar"');
});

test("every area is inside the shell's one page container", () => {
  // The frame comes from the shell: the trace, the cards, the context and the workflows all use `.page`.
  for (const file of [
    "areas/trace/screen.tsx",
    "areas/patrol/components/BoardPage.tsx",
    "areas/patrol/components/WorkflowsPage.tsx",
    "areas/context/views.tsx",
  ]) {
    const source = readFileSync(join(import.meta.dir, file), "utf8");
    expect([file, source.includes('className="page')]).toEqual([file, true]);
  }
  // And the recipe itself lives in one place, with one maximum width.
  expect(readFileSync(join(import.meta.dir, "shell.css"), "utf8")).toMatch(/\.page \{[^}]*max-width: 1280px/);
});

test("a route the client does not know is a page of the shell, with a way home", () => {
  const html = render("/settings");
  const main = mainOf(html);
  expect(main).toContain("This page does not exist");
  expect(main).toContain('href="/"');
  // The shell's own frame is still around it: the two bands and the brand are there.
  expect(bandOne(html)).toContain("Patrol");
});
