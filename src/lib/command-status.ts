/**
 * The error the worker's reaper writes when it gives up on a command. It marks
 * a TIMEOUT as the server's guess rather than the agent's report: the agent
 * spools results across disconnects and restarts, so the real outcome can
 * still arrive, and it replaces this one (but never another real result).
 *
 * Plain module, no zod: the browser reducer imports it.
 */
export const REAPER_TIMEOUT_ERROR = "No response from agent before timeout";

export function isReaperTimeout(status: string, error: string | null | undefined) {
  return status === "TIMEOUT" && error === REAPER_TIMEOUT_ERROR;
}
