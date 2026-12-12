/** The real install job's sequence, independent of the machine it is running on. */
export type Scenario = {
  install(ids: string[]): Promise<void>;
  firstUser(): Promise<void>;
  check(): Promise<void>;
  doctor(): Promise<void>;
  snapshot(): string;
  token(): string;
  rotate(id: string): Promise<void>;
  remove(id: string): Promise<void>;
};

export function subsets(ids: readonly string[]): string[][] {
  return [[], ...ids.map((id) => [id]), [...ids]];
}

export async function exerciseInstall(ids: string[], machine: Scenario): Promise<void> {
  await machine.install(ids);
  await machine.firstUser();
  await machine.check();
  await machine.doctor();
  const before = machine.snapshot();
  await machine.install(ids);
  if (machine.snapshot() !== before) throw new Error("The second install changed installation files");
  if (ids.includes("omnipatrol") && ids.includes("tracepatrol")) {
    const token = machine.token();
    if (!token) throw new Error("Telemetry is not paired before rotation");
    await machine.rotate("tracepatrol");
    const rotated = machine.token();
    if (!rotated || rotated === token) throw new Error("Telemetry was not paired again after rotation");
    await machine.doctor();
  }
  for (const id of ids) {
    await machine.remove(id);
    await machine.doctor();
    await machine.install([id]);
    await machine.doctor();
  }
}
