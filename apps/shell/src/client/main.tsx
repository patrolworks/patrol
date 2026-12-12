import { createRoot } from "react-dom/client";
import "../../../../design/archify-tokens.css";
import "../../../../design/archify-components.css";
import "./shell.css";
import { App } from "./app.tsx";
import { areas } from "./discovery.ts";

const root = document.getElementById("root");
if (root) createRoot(root).render(<App areas={areas} />);
