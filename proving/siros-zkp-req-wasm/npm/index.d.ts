export interface Circuit {
  readonly system: string;
  readonly file: string;
  readonly size: number;
}
export interface Prover {
  /** Pass together with prove so the engine offers exactly the installed circuits. */
  readonly proofSystems: readonly string[];
  /** Supply this callback directly to the wallet proof host. */
  prove(job: Uint8Array): Promise<Uint8Array>;
  /** Cancel any pending worker jobs and release cached provers. */
  close(): void;
}
export function createZkpProver(options?: {
  /** By default, use a dedicated worker when running on the main browser thread. */
  worker?: boolean;
  /** Called once per requested circuit. The bundled build supplies local files. */
  loadCircuit?(circuit: Circuit): Uint8Array | Promise<Uint8Array>;
}): Prover;
