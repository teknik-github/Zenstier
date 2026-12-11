import { headers } from "next/headers";
import { requirePermissionPage } from "@/server/modules/teams/context";
import { PERMISSION_CATALOGUE } from "@/server/modules/teams/permissions";
import {
  API_TOKEN_PERMISSIONS,
  listApiTokens,
} from "@/server/modules/api/api-token.service";
import { ApiTokens } from "@/components/teams/api-tokens";
import { canVerifyClientAddress } from "@/server/infrastructure/net/client-ip";

export default async function ApiTokensPage() {
  const ctx = await requirePermissionPage("api_token:manage");
  const tokens = await listApiTokens(ctx.team.id);

  const headerList = await headers();
  const host = headerList.get("host") ?? "localhost:3020";
  const proto = headerList.get("x-forwarded-proto") ?? "http";

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Tokens let scripts and CI pipelines use the REST API for this team.
      </p>
      <ApiTokens
        baseUrl={`${proto}://${host}`}
        grantable={API_TOKEN_PERMISSIONS.map((key) => {
          const meta = PERMISSION_CATALOGUE.find((p) => p.key === key)!;
          return {
            key,
            label: meta.label,
            description: meta.description,
            held: ctx.can(key),
          };
        })}
        tokens={tokens.map((t) => ({
          id: t.id,
          name: t.name,
          tokenPrefix: t.tokenPrefix,
          permissions: t.permissions,
          createdBy: t.createdBy.name ?? t.createdBy.email,
          createdAt: t.createdAt.toISOString(),
          expiresAt: t.expiresAt?.toISOString() ?? null,
          lastUsedAt: t.lastUsedAt?.toISOString() ?? null,
          revokedAt: t.revokedAt?.toISOString() ?? null,
          allowedCidrs: t.allowedCidrs,
          lastUsedIp: t.lastUsedIp,
        }))}
        canRestrictByIp={canVerifyClientAddress()}
      />
    </div>
  );
}
