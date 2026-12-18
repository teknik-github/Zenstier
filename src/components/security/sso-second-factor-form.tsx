"use client";

import { useActionState } from "react";
import { useFormStatus } from "react-dom";
import { ShieldCheckIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { logoutAction } from "@/app/_actions/auth";
import { completeSsoSecondFactorAction, type SsoSecondFactorState } from "@/app/_actions/sso";

function SubmitButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Checking…" : "Continue"}
    </Button>
  );
}

export function SsoSecondFactorForm({ email }: { email: string }) {
  const [state, formAction] = useActionState<SsoSecondFactorState, FormData>(
    completeSsoSecondFactorAction,
    {},
  );

  return (
    <Card className="w-full max-w-sm">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldCheckIcon className="size-4" />
          Two-factor authentication
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">
          You signed in with single sign-on as{" "}
          <span className="font-medium text-foreground">{email}</span>. This
          account also has two-factor authentication: enter a code from your
          authenticator app, or a recovery code.
        </p>
        <form action={formAction} className="space-y-3">
          <div className="space-y-1">
            <label htmlFor="sso-totp" className="block text-sm font-medium">
              Code
            </label>
            <Input
              id="sso-totp"
              name="code"
              placeholder="123456"
              autoComplete="one-time-code"
              autoFocus
              required
              maxLength={64}
              className="font-mono"
            />
          </div>
          {state.error && <p className="text-sm text-destructive">{state.error}</p>}
          <SubmitButton />
        </form>
        <form action={logoutAction}>
          <Button type="submit" variant="link" className="h-auto p-0 text-sm">
            Sign out instead
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}
