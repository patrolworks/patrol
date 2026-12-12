import type { Area } from "./areas/types.ts";

const paths = import.meta.glob<{ default: Area }>("./areas/*/index.ts", { eager: true });
export const areas = Object.values(paths).map((module) => module.default);
