"use client";

import { useActionState, useEffect, useRef, useState, useTransition } from "react";
import { useFormStatus } from "react-dom";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import {
  removeTelegramGatewayAction,
  saveTelegramGatewayAction,
  type TelegramActionState,
} from "@/app/_actions/telegram";

function SaveButton({ replacing }: { replacing: boolean }) {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Checking with Telegram…" : replacing ? "Replace token" : "Connect bot"}
    </Button>
  );
}

function ago(iso: string | null): string {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  return new Date(iso).toLocaleString();
}

export function TelegramGatewaySettings({
  gateway,
  canManage,
  ipRestricted,
}: {
  /** Never carries the token. */
  gateway: {
    botUsername: string;
    enabled: boolean;
    lastError: string | null;
    lastPollAt: string | null;
    linkedMembers: number;
  } | null;
  canManage: boolean;
  ipRestricted: boolean;
}) {
  const router = useRouter();
  const [state, formAction] = useActionState<TelegramActionState, FormData>(saveTelegramGatewayAction, {});
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [removing, startRemove] = useTransition();
  const [removeError, setRemoveError] = useState<string | null>(null);
  const formRef = useRef<HTMLFormElement>(null);

  // The field is write-only: clear it once the server has the token.
  useEffect(() => {
    if (state.ok) formRef.current?.reset();
  }, [state]);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Telegram gateway</CardTitle>
      </CardHeader>
      <CardContent className="space-y-5">
        <p className="text-sm text-muted-foreground">
          Lets members chat with the AI assistant from Telegram once they link
          their account on the Security page. The worker polls the bot, so the
          dashboard needs no public address. Commands the assistant proposes
          arrive with a Run button that sends them as the member, through
          their role and the approval policy; approvers can opt in to approve
          or reject requests from Telegram. Run and Approve ask for a fresh
          code from the member&apos;s authenticator app, so members without
          two-factor authentication can chat but not act.
        </p>

        {ipRestricted && (
          <p role="status" className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
            This team restricts members by IP address. Telegram messages come
            from Telegram&apos;s servers, so the bot stays silent while the
            allowlist is set.
          </p>
        )}

        {gateway ? (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-muted-foreground">Bot</dt>
            <dd>
              <a
                href={`https://t.me/${gateway.botUsername}`}
                target="_blank"
                rel="noreferrer"
                className="font-mono underline underline-offset-2"
              >
                @{gateway.botUsername}
              </a>
            </dd>
            <dt className="text-muted-foreground">Status</dt>
            <dd>
              {!gateway.enabled ? (
                <span className="text-destructive">Stopped</span>
              ) : gateway.lastError ? (
                <span className="text-destructive">Problem</span>
              ) : (
                "Running"
              )}
              <span className="text-muted-foreground"> · last poll {ago(gateway.lastPollAt)}</span>
            </dd>
            {gateway.lastError && (
              <>
                <dt className="text-muted-foreground">Error</dt>
                <dd className="text-destructive">{gateway.lastError}</dd>
              </>
            )}
            <dt className="text-muted-foreground">Linked</dt>
            <dd>
              {gateway.linkedMembers} member{gateway.linkedMembers === 1 ? "" : "s"}
            </dd>
          </dl>
        ) : (
          <ol className="list-decimal space-y-1 pl-5 text-sm">
            <li>
              In Telegram, open <span className="font-mono">@BotFather</span>, send{" "}
              <span className="font-mono">/newbot</span> and follow the prompts.
            </li>
            <li>Paste the token it gives you below. Use a bot for this team only.</li>
          </ol>
        )}

        {canManage ? (
          <>
            <form ref={formRef} action={formAction} className="space-y-2">
              <label htmlFor="tg-token" className="block text-sm font-medium">
                {gateway ? "New bot token" : "Bot token"}
              </label>
              <Input
                id="tg-token"
                name="token"
                type="password"
                autoComplete="off"
                spellCheck={false}
                placeholder="123456789:AA…"
                maxLength={200}
                className="w-full max-w-md font-mono"
              />
              <p className="text-xs text-muted-foreground">
                Stored encrypted and never shown again. Saving checks the token
                with Telegram and removes any webhook on the bot.
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <SaveButton replacing={Boolean(gateway)} />
                {gateway && (
                  <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
                    <AlertDialogTrigger
                      render={
                        <Button type="button" variant="outline" disabled={removing}>
                          {removing ? "Removing…" : "Remove bot"}
                        </Button>
                      }
                    />
                    <AlertDialogContent>
                      <AlertDialogHeader>
                        <AlertDialogTitle>Remove the Telegram bot?</AlertDialogTitle>
                        <AlertDialogDescription>
                          The bot stops answering and every member&apos;s link is
                          removed. Buttons already sent stop working.
                        </AlertDialogDescription>
                      </AlertDialogHeader>
                      <AlertDialogFooter>
                        <AlertDialogCancel>Cancel</AlertDialogCancel>
                        <AlertDialogAction
                          variant="destructive"
                          onClick={() => {
                            setConfirmOpen(false);
                            startRemove(async () => {
                              const r = await removeTelegramGatewayAction();
                              setRemoveError(r.error ?? null);
                              router.refresh();
                            });
                          }}
                        >
                          Remove bot
                        </AlertDialogAction>
                      </AlertDialogFooter>
                    </AlertDialogContent>
                  </AlertDialog>
                )}
              </div>
            </form>
            {state.error && (
              <p role="alert" className="text-sm text-destructive">
                {state.error}
              </p>
            )}
            {removeError && (
              <p role="alert" className="text-sm text-destructive">
                {removeError}
              </p>
            )}
            {state.ok && (
              <p className="text-sm text-muted-foreground">
                Connected to @{state.botUsername}. Members can link their accounts now.
              </p>
            )}
          </>
        ) : (
          <p className="text-xs text-muted-foreground">Your role cannot change team settings.</p>
        )}
      </CardContent>
    </Card>
  );
}
