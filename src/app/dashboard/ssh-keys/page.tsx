import { requirePermissionPage } from "@/server/modules/teams/context";
import { listKeyIndex } from "@/server/modules/host-access/host-access.service";
import { KeyIndex } from "@/components/host-access/key-index";

/**
 * Every SSH key in the team's inventories by fingerprint: which hosts and
 * accounts carry it. Reading needs device:read; revoking or adding keys
 * needs host_access:manage.
 */
export default async function SshKeysPage({
  searchParams,
}: {
  searchParams: Promise<{ [key: string]: string | string[] | undefined }>;
}) {
  const ctx = await requirePermissionPage("device:read");
  const { q } = await searchParams;
  const { keys, devices } = await listKeyIndex(ctx.team.id);

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <KeyIndex
        keys={keys}
        devices={devices.map((d) => ({ ...d, collectedAt: d.collectedAt?.toISOString() ?? null }))}
        canManage={ctx.can("host_access:manage")}
        initialQuery={typeof q === "string" ? q.slice(0, 200) : ""}
      />
    </div>
  );
}
