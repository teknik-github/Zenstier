"use client";

import * as React from "react";
import { Button } from "@/components/ui/button";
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
import { setScriptArchivedAction } from "@/app/_actions/scripts";

export function ArchiveScriptButton({
  scriptId,
  name,
  archived,
}: {
  scriptId: string;
  name: string;
  archived: boolean;
}) {
  const [pending, startTransition] = React.useTransition();
  const [error, setError] = React.useState<string | null>(null);

  const run = (value: boolean) =>
    startTransition(async () => {
      const result = await setScriptArchivedAction(scriptId, value);
      setError(result.error ?? null);
    });

  if (archived) {
    return (
      <span className="flex items-center gap-2">
        <Button size="sm" variant="outline" disabled={pending} onClick={() => run(false)}>
          Restore
        </Button>
        {error && <span className="text-sm text-destructive">{error}</span>}
      </span>
    );
  }

  return (
    <span className="flex items-center gap-2">
      <AlertDialog>
        <AlertDialogTrigger
          render={
            <Button size="sm" variant="destructive" disabled={pending}>
              Archive
            </Button>
          }
        />
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Archive {name}?</AlertDialogTitle>
            <AlertDialogDescription>
              It can no longer be run from the dashboard, the console or the
              API. Its versions and past runs are kept, and it can be restored.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => run(true)}>
              Archive script
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      {error && <span className="text-sm text-destructive">{error}</span>}
    </span>
  );
}
