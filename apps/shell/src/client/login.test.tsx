import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { Login } from "./login.tsx";
import { OperatorOnly, SessionContext } from "./session.tsx";

test("login renders localized username and password fields", () => {
  const html = renderToStaticMarkup(<Login locale="pt-BR" onLogin={() => {}} />);
  expect(html).toContain("Usuário");
  expect(html).toContain("Senha");
  expect(html).toContain('type="password"');
});

test("operator-only controls are hidden from viewers", () => {
  const render = (role: "viewer" | "operator") =>
    renderToStaticMarkup(
      <SessionContext.Provider value={{ username: "user", role }}>
        <OperatorOnly>
          <button type="button">{"action"}</button>
        </OperatorOnly>
      </SessionContext.Provider>,
    );
  expect(render("viewer")).not.toContain("button");
  expect(render("operator")).toContain("button");
});
