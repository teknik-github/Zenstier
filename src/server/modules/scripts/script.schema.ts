import { z } from "zod";
import {
  INTERPRETERS,
  MAX_BODY_LENGTH,
  SCRIPT_NAME_PATTERN,
  scriptParamsSchema,
} from "@/lib/scripts";

export const scriptInputSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Name is required")
    .regex(
      SCRIPT_NAME_PATTERN,
      "Names are up to 64 letters, digits, dots, dashes and underscores, with no spaces",
    ),
  description: z
    .string()
    .trim()
    .max(500)
    .optional()
    .transform((v) => v || null),
  interpreter: z.enum(INTERPRETERS),
  body: z
    .string()
    .min(1, "The script body is empty")
    .max(MAX_BODY_LENGTH, `Scripts are at most ${MAX_BODY_LENGTH} characters`)
    .refine((v) => v.trim().length > 0, "The script body is empty")
    .refine((v) => !v.includes("\0"), "The script body contains a NUL byte"),
  parameters: scriptParamsSchema,
});

export type ScriptInput = z.infer<typeof scriptInputSchema>;

/** Where and how to run a script. Values are validated against the version. */
export const runScriptSchema = z
  .object({
    /** Defaults to the latest version. */
    version: z.number().int().positive().optional(),
    parameters: z.record(z.string(), z.unknown()).default({}),
    deviceIds: z.array(z.string().min(1)).max(500).default([]),
    groupId: z.string().min(1).optional().nullable(),
    broadcast: z.boolean().default(false),
    timeoutMs: z.number().int().min(1_000).max(3_600_000).default(60_000),
  })
  .refine((v) => v.deviceIds.length > 0 || v.groupId, {
    message: "Select at least one device or a group",
    path: ["deviceIds"],
  });

export type RunScriptInput = z.infer<typeof runScriptSchema>;
