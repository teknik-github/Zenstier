/**
 * Bounds the live output chunks the worker stores per command.
 *
 * The agent streams a command's output as `chunk` messages in parallel with
 * its capped capture, and the stream itself is not capped: a chatty command
 * (or a hostile agent inventing sequence numbers) could otherwise write rows
 * without end. The final `result` stays authoritative and carries the
 * agent's own capped stdout/stderr (exec.max_output_bytes, 1 MiB per stream
 * by default), so these limits sit just above two full default streams.
 * Past either limit the worker stores one SYSTEM marker and drops the rest.
 *
 * Pure bookkeeping: `seed` loads what is already stored for a command the
 * first time it is seen (a restarted worker), and decisions after that are
 * synchronous, so concurrent chunks of one command cannot both slip under
 * the limit.
 */
export const OUTPUT_CHUNK_LIMITS = {
  /** Total chunk bytes (UTF-8) stored per command. */
  bytes: 2 * 1024 * 1024 + 64 * 1024,
  /** Chunk rows stored per command. */
  chunks: 4096,
} as const;

/** `seq` of the marker row; above anything an agent assigns. */
export const OUTPUT_TRUNCATED_SEQ = 2_147_483_647;

export type ChunkVerdict = "store" | "truncate" | "drop";

export interface StoredOutput {
  bytes: number;
  chunks: number;
  /** A truncation marker is already stored. */
  capped: boolean;
}

export class OutputBudget {
  private readonly usage = new Map<string, StoredOutput>();
  private readonly seeding = new Map<string, Promise<StoredOutput>>();

  private readonly seed: (commandId: string) => Promise<StoredOutput>;
  private readonly limits: { bytes: number; chunks: number };
  /** Commands tracked at once; the oldest are forgotten (and re-seeded). */
  private readonly maxTracked: number;

  constructor(
    seed: (commandId: string) => Promise<StoredOutput>,
    limits: { bytes: number; chunks: number } = OUTPUT_CHUNK_LIMITS,
    maxTracked = 10_000,
  ) {
    this.seed = seed;
    this.limits = limits;
    this.maxTracked = maxTracked;
  }

  private async load(commandId: string): Promise<StoredOutput> {
    const known = this.usage.get(commandId);
    if (known) return known;
    let pending = this.seeding.get(commandId);
    if (!pending) {
      pending = this.seed(commandId).then((stored) => {
        // Another chunk may have finished seeding first; keep its object.
        const current = this.usage.get(commandId) ?? { ...stored };
        this.usage.set(commandId, current);
        this.seeding.delete(commandId);
        this.evict();
        return current;
      }, (err) => {
        this.seeding.delete(commandId);
        throw err;
      });
      this.seeding.set(commandId, pending);
    }
    return pending;
  }

  private evict() {
    while (this.usage.size > this.maxTracked) {
      const oldest = this.usage.keys().next().value;
      if (oldest === undefined) return;
      this.usage.delete(oldest);
    }
  }

  /**
   * Reserves room for a chunk of `bytes`. "truncate" is returned exactly
   * once per command: the caller stores the marker then.
   */
  async reserve(commandId: string, bytes: number): Promise<ChunkVerdict> {
    const u = await this.load(commandId);
    if (u.capped) return "drop";
    if (u.bytes + bytes > this.limits.bytes || u.chunks + 1 > this.limits.chunks) {
      u.capped = true;
      return "truncate";
    }
    u.bytes += bytes;
    u.chunks += 1;
    return "store";
  }

  /** Gives back a reservation whose row turned out to be a duplicate. */
  refund(commandId: string, bytes: number) {
    const u = this.usage.get(commandId);
    if (!u) return;
    u.bytes = Math.max(0, u.bytes - bytes);
    u.chunks = Math.max(0, u.chunks - 1);
  }

  forget(commandId: string) {
    this.usage.delete(commandId);
  }
}
