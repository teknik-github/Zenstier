"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  createTelegramLinkCodeAction,
  setTelegramApprovalNotificationsAction,
  unlinkTelegramAction,
} from "@/app/_actions/telegram";

export function TelegramLinkSettings({
  teamName,
  botUsername,
  link,
  canApprove,
  ipRestricted,
}: {
  teamName: string;
  /** Null when the team has no working bot. */
  botUsername: string | null;
  link: { linked: boolean; username: string | null; telegramUserId: string | null; linkedAt: string | null; notifyApprovals: boolean };
  canApprove: boolean;
  ipRestricted: boolean;
}) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const [code, setCode] = useState<{ code: string; expiresAt: string; deepLink: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notify, setNotify] = useState(link.notifyApprovals);

  const run = (fn: () => Promise<{ ok?: boolean; error?: string }>, after?: () => void) =>
    start(async () => {
      setError(null);
      const r = await fn();
      if (r.error) setError(r.error);
      else after?.();
      router.refresh();
    });

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Telegram</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {!botUsername ? (
          <p className="text-sm text-muted-foreground">
            {teamName} has no Telegram bot. A member who can manage team
            settings can connect one under Team settings.
          </p>
        ) : link.linked ? (
          <>
            <p className="text-sm">
              Linked to{" "}
              <span className="font-mono">
                {link.username ? `@${link.username}` : `Telegram user ${link.telegramUserId}`}
              </span>{" "}
              for {teamName}. Chat with{" "}
              <a href={`https://t.me/${botUsername}`} target="_blank" rel="noreferrer" className="font-mono underline underline-offset-2">
                @{botUsername}
              </a>
              ; it answers as you, with your role&apos;s permissions.
            </p>
            {ipRestricted && (
              <p className="text-sm text-muted-foreground">
                The bot is silent while {teamName} restricts access by IP address.
              </p>
            )}
            {canApprove && (
              <label className="flex items-start gap-2 text-sm">
                <Checkbox
                  checked={notify}
                  disabled={pending}
                  onCheckedChange={(v) => {
                    const on = v === true;
                    setNotify(on);
                    run(() => setTelegramApprovalNotificationsAction(on));
                  }}
                />
                <span>
                  Send me new approval requests with Approve and Reject buttons.
                  <span className="block text-xs text-muted-foreground">
                    The same rules apply as in the dashboard: never your own
                    requests, and only kinds your role may decide.
                  </span>
                </span>
              </label>
            )}
            <Button variant="outline" disabled={pending} onClick={() => run(unlinkTelegramAction, () => setCode(null))}>
              Unlink Telegram
            </Button>
          </>
        ) : (
          <>
            <p className="text-sm text-muted-foreground">
              Chat with the AI assistant from Telegram. Generate a code, then
              send it to{" "}
              <span className="font-mono">@{botUsername}</span> in a private chat.
              The code works once, for 10 minutes. &ldquo;Sign out
              everywhere&rdquo; also unlinks Telegram. Running a command or
              approving a request from Telegram needs two-factor
              authentication: the bot asks for a code from your authenticator
              app each time.
            </p>
            {code ? (
              <div className="space-y-2 rounded-md border px-3 py-3">
                <p className="text-sm">
                  Send this to <span className="font-mono">@{botUsername}</span>:
                </p>
                <p className="select-all font-mono text-lg tracking-wider">/link {code.code}</p>
                <p className="text-xs text-muted-foreground">
                  Expires at {new Date(code.expiresAt).toLocaleTimeString()}. Or{" "}
                  <a href={code.deepLink} target="_blank" rel="noreferrer" className="underline underline-offset-2">
                    open the bot in Telegram
                  </a>{" "}
                  and press Start. Then reload this page.
                </p>
              </div>
            ) : null}
            <Button
              disabled={pending}
              onClick={() =>
                start(async () => {
                  setError(null);
                  const r = await createTelegramLinkCodeAction();
                  if (r.error || !r.code) setError(r.error ?? "Could not create a code");
                  else setCode({ code: r.code, expiresAt: r.expiresAt!, deepLink: r.deepLink! });
                })
              }
            >
              {code ? "New code" : "Link Telegram"}
            </Button>
          </>
        )}
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
