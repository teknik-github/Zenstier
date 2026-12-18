"use client";

import * as React from "react";
import { ShieldCheckIcon } from "lucide-react";
import { stepUpAction } from "@/app/_actions/step-up";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";

type Run = <T extends { stepUp?: boolean } | undefined>(action: () => Promise<T>) => Promise<T>;

const StepUpContext = React.createContext<Run | null>(null);

/**
 * Sensitive Server Actions answer `{ stepUp: true }` when the account has
 * 2FA and this browser has no fresh step-up grant. `withStepUp(action)` then
 * asks for a code, exchanges it for a grant (stepUpAction) and runs the
 * action once more. Cancelling returns the original refusal, whose `error`
 * the caller already shows.
 */
export function StepUpProvider({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false);
  const [code, setCode] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);
  const [pending, startTransition] = React.useTransition();
  const resolver = React.useRef<((ok: boolean) => void) | null>(null);

  const finish = (ok: boolean) => {
    resolver.current?.(ok);
    resolver.current = null;
    setOpen(false);
    setCode("");
    setError(null);
  };

  const ask = () =>
    new Promise<boolean>((resolve) => {
      resolver.current?.(false);
      resolver.current = resolve;
      setError(null);
      setOpen(true);
    });

  const withStepUp: Run = async (action) => {
    const first = await action();
    if (!first?.stepUp) return first;
    if (!(await ask())) return first;
    return action();
  };

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    startTransition(async () => {
      const result = await stepUpAction(code);
      if (result.ok) finish(true);
      else setError(result.error ?? "That code was not accepted");
    });
  };

  return (
    <StepUpContext.Provider value={withStepUp}>
      {children}
      <Dialog open={open} onOpenChange={(next) => !next && finish(false)}>
        <DialogContent>
          <form onSubmit={submit} className="grid gap-4">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <ShieldCheckIcon className="size-4" />
                Confirm it&apos;s you
              </DialogTitle>
              <DialogDescription>
                This change needs a current code from your authenticator app.
                Once confirmed, this browser is not asked again for 10 minutes.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-1">
              <label htmlFor="step-up-code" className="block text-sm font-medium">
                Authenticator code
              </label>
              <Input
                id="step-up-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="123456"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={7}
                autoFocus
                required
                className="w-40 font-mono"
              />
              <p className="text-xs text-muted-foreground">
                Recovery codes are not accepted here.
              </p>
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => finish(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={pending || code.trim().length < 6}>
                {pending ? "Checking…" : "Confirm"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </StepUpContext.Provider>
  );
}

/** Wraps a sensitive action so a step-up refusal asks for a code and retries. */
export function useStepUp(): Run {
  return React.useContext(StepUpContext) ?? ((action) => action());
}
