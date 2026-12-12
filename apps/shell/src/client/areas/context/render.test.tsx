import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { RepositoriesResponse, SnapshotDetail, SnapshotsResponse } from "./api.ts";
import { I18nProvider } from "./i18n/index.tsx";
import { RepositoryList, SnapshotDetailView, SnapshotList } from "./views.tsx";

const fixture = JSON.parse(
  readFileSync(new URL("../../../../../../contract/contextpatrol/read-api.example.json", import.meta.url), "utf8"),
) as {
  repositories: RepositoriesResponse;
  snapshots: SnapshotsResponse;
  snapshot: SnapshotDetail;
};

const render = (node: ReactNode, locale: "en" | "pt-BR" = "en"): string =>
  renderToStaticMarkup(<I18nProvider locale={locale}>{node}</I18nProvider>);

describe("the repository list", () => {
  test("renders the fixture repository with its count and latest commit", () => {
    const html = render(<RepositoryList repositories={fixture.repositories.repositories} onOpen={() => {}} />);
    expect(html).toContain("example/project");
    expect(html).toContain("0123456");
    expect(html).toContain("2026");
  });

  test("says when the service has no repository, in both locales", () => {
    expect(render(<RepositoryList repositories={[]} onOpen={() => {}} />)).toContain(
      "No repository is registered on this service.",
    );
    expect(render(<RepositoryList repositories={[]} onOpen={() => {}} />, "pt-BR")).toContain(
      "Nenhum repositório está registrado neste serviço.",
    );
  });
});

describe("the snapshot list", () => {
  test("renders a page and offers the next one only when the service has one", () => {
    const html = render(
      <SnapshotList
        repo="example/project"
        snapshots={fixture.snapshots.snapshots}
        hasMore
        loading={false}
        onOpen={() => {}}
        onMore={() => {}}
      />,
    );
    expect(html).toContain("0123456");
    expect(html).toContain("Load more");
    expect(
      render(
        <SnapshotList
          repo="example/project"
          snapshots={fixture.snapshots.snapshots}
          hasMore={false}
          loading={false}
          onOpen={() => {}}
          onMore={() => {}}
        />,
      ),
    ).not.toContain("Load more");
  });
});

describe("the snapshot detail", () => {
  const detail = (): string =>
    render(
      <SnapshotDetailView
        repo="example/project"
        detail={fixture.snapshot}
        text={null}
        loadingText={false}
        error=""
        onOpenDocument={() => {}}
        onCloseDocument={() => {}}
      />,
    );

  test("renders the summary, the signals and the documents of the fixture", () => {
    const html = detail();
    expect(html).toContain("typescript");
    expect(html).toContain("src/main.ts");
    expect(html).toContain("View text");
  });

  test("renders a document as text, never as markup or a link", () => {
    const body = '<img src=x onerror="alert(1)"> [docs](https://example.com)\n<script>alert(1)</script>';
    const html = render(
      <SnapshotDetailView
        repo="example/project"
        detail={fixture.snapshot}
        text={{ path: "src/main.ts", body }}
        loadingText={false}
        error=""
        onOpenDocument={() => {}}
        onCloseDocument={() => {}}
      />,
    );
    expect(html).toContain("&lt;img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("javascript:");
    // The only anchor is the route back, never one built from the document text.
    expect(html.match(/<a /g)?.length).toBe(1);
    expect(html).toContain("[docs](https://example.com)");
  });

  test("shows a translated message for a refused document", () => {
    const html = render(
      <SnapshotDetailView
        repo="example/project"
        detail={fixture.snapshot}
        text={null}
        loadingText={false}
        error="This document is too large to show."
        onOpenDocument={() => {}}
        onCloseDocument={() => {}}
      />,
    );
    expect(html).toContain("This document is too large to show.");
  });
});
