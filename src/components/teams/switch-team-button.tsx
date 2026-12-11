"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { switchTeamAction } from "@/app/_actions/teams";

/** Makes another team active, then opens the dashboard in it. */
export function SwitchTeamButton({ teamId }: { teamId: string }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string | null>(null);
  return (
    <div className="flex items-center gap-2">
      {error && <span className="text-xs text-destructive">{error}</span>}
      <Button
        size="sm"
        disabled={pending}
        onClick={() =>
          startTransition(async () => {
            const result = await switchTeamAction(teamId);
            if (result.error) setError(result.error);
            else router.push("/dashboard");
          })
        }
      >
        Switch
      </Button>
    </div>
  );
}
