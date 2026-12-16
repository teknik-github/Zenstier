"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission, requireTeamContext } from "@/server/modules/teams/context";
import {
  TelegramGatewayError,
  configureGateway,
  createLinkCode,
  removeGateway,
  setApprovalNotifications,
  unlinkAccount,
} from "@/server/modules/telegram/gateway.service";

/*
 * Every action authorises itself (Server Actions are reachable by direct
 * POST). The bot token only ever travels browser -> server: no action
 * returns it, and the settings card never receives it.
 */

export interface TelegramActionState {
  ok?: boolean;
  error?: string;
  code?: string;
  expiresAt?: string;
  botUsername?: string;
  deepLink?: string;
}

function fail(err: unknown): TelegramActionState {
  if (err instanceof TelegramGatewayError) return { error: err.message };
  throw err;
}

export async function saveTelegramGatewayAction(
  _prev: TelegramActionState,
  formData: FormData,
): Promise<TelegramActionState> {
  const ctx = await requirePermission("team:manage_settings");
  const token = z.string().max(200).safeParse(formData.get("token")?.toString() ?? "");
  if (!token.success || !token.data.trim()) return { error: "Paste the bot token from @BotFather" };
  try {
    const view = await configureGateway(ctx.user.id, ctx.team.id, token.data);
    revalidatePath("/dashboard/team/settings");
    return { ok: true, botUsername: view.botUsername };
  } catch (err) {
    return fail(err);
  }
}

export async function removeTelegramGatewayAction(): Promise<TelegramActionState> {
  const ctx = await requirePermission("team:manage_settings");
  try {
    await removeGateway(ctx.user.id, ctx.team.id);
    revalidatePath("/dashboard/team/settings");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

/** A one-time code for the caller to send to the team's bot. */
export async function createTelegramLinkCodeAction(): Promise<TelegramActionState> {
  const ctx = await requireTeamContext();
  try {
    return { ok: true, ...(await createLinkCode(ctx.user.id, ctx.team.id)) };
  } catch (err) {
    return fail(err);
  }
}

export async function unlinkTelegramAction(): Promise<TelegramActionState> {
  const ctx = await requireTeamContext();
  await unlinkAccount(ctx.user.id, ctx.team.id, "dashboard");
  revalidatePath("/dashboard/security");
  return { ok: true };
}

export async function setTelegramApprovalNotificationsAction(on: boolean): Promise<TelegramActionState> {
  const ctx = await requireTeamContext();
  const parsed = z.boolean().safeParse(on);
  if (!parsed.success) return { error: "Invalid value" };
  // Only approvers get cards; turning it on without the permission would be a no-op.
  if (parsed.data && !ctx.can("command:approve")) return { error: "Your role cannot decide approval requests" };
  try {
    await setApprovalNotifications(ctx.user.id, ctx.team.id, parsed.data);
    revalidatePath("/dashboard/security");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}
