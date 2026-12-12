import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { ModulesProvider, useModuleActive } from "./modules.tsx";

const Probe = () => <span>{useModuleActive("tracepatrol") ? "on" : "off"}</span>;
const status = (id: string, installed: boolean, healthy: boolean) => ({ id, installed, healthy, version: "1234567" });

test("a screen learns whether another module is installed and healthy", () => {
  const html = (modules: ReturnType<typeof status>[]) =>
    renderToStaticMarkup(
      <ModulesProvider modules={modules}>
        <Probe />
      </ModulesProvider>,
    );
  expect(html([status("tracepatrol", true, true)])).toContain("on");
  expect(html([status("tracepatrol", true, false)])).toContain("off");
  expect(html([status("tracepatrol", false, false)])).toContain("off");
  expect(html([status("omnipatrol", true, true)])).toContain("off");
  expect(renderToStaticMarkup(<Probe />)).toContain("off");
});
