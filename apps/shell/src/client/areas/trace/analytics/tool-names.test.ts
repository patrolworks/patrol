import { expect, test } from "bun:test";
import { toolName } from "./tool-names";

test("the same tool has one name, whatever the harness called it", () => {
  expect(toolName("Bash")).toBe("bash");
  expect(toolName("bash")).toBe("bash");
  expect(toolName("shell")).toBe("bash");
  expect(toolName("Read")).toBe("read");
  expect(toolName("read_file")).toBe("read");
  // An unknown tool keeps its name, only in one case.
  expect(toolName("WebSearch")).toBe("websearch");
  expect(toolName(null)).toBe("");
});
