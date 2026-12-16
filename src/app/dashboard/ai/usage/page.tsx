import Link from "next/link";
import { requirePermissionPage } from "@/server/modules/teams/context";
import { getAiSettings, effectiveModel } from "@/server/modules/ai/settings.service";
import { usageInsights } from "@/server/modules/ai/usage.service";
import { formatTokens } from "@/server/modules/ai/pricing";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

function cost(v: number | null): string {
  if (v === null) return "—";
  return v < 0.01 ? v.toFixed(4) : v.toFixed(2);
}

function cacheRate(prompt: number, cached: number): string {
  return prompt ? `${Math.round((cached / prompt) * 100)}%` : "—";
}

/**
 * AI insights, like `hermes insights`: tokens, cache effectiveness, tool
 * use and estimated cost. Members with audit access see the whole team; the
 * rest see only their own usage.
 */
export default async function AiUsagePage() {
  const ctx = await requirePermissionPage("ai:use");
  const teamWide = ctx.can("audit:read");
  const [insights, settings] = await Promise.all([
    usageInsights(ctx.team.id, teamWide ? {} : { userId: ctx.user.id }),
    getAiSettings(ctx.team.id),
  ]);
  const quota = settings.monthlyTokenQuota;
  const quotaPct = quota ? Math.min(100, Math.round((insights.teamMonthTokens / quota) * 100)) : null;
  const maxDay = Math.max(1, ...insights.perDay.map((d) => d.promptTokens + d.completionTokens));
  const p = insights.period;

  const stats: [string, string, string?][] = [
    [
      "Team tokens this month",
      formatTokens(insights.teamMonthTokens),
      quota ? `of ${formatTokens(quota)} quota (${quotaPct}%)` : "no quota set",
    ],
    [`Requests, last ${insights.days} days`, p.requests.toLocaleString("en-US"), `${p.errors} failed`],
    ["Prompt cache hits", cacheRate(p.promptTokens, p.cachedTokens), `${formatTokens(p.cachedTokens)} cached tokens`],
    ["Tool calls", p.toolCalls.toLocaleString("en-US"), `avg latency ${(p.avgLatencyMs / 1000).toFixed(1)}s per request`],
    [
      "Estimated cost",
      insights.pricesConfigured ? cost(p.cost) : "—",
      insights.pricesConfigured ? `last ${insights.days} days, from AI_PRICE_* settings` : "set AI_PRICE_*_PER_MTOK to estimate",
    ],
  ];

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <div className="flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
        <Link href="/dashboard/ai" className="hover:underline">
          ← AI console
        </Link>
        <span>
          {teamWide ? "Usage for the whole team." : "Your own usage. Members with audit access see the whole team."} Model:{" "}
          <code>{effectiveModel(settings)}</code>.
        </span>
      </div>

      {quotaPct !== null && (
        <div className="space-y-1">
          <div className="h-2 overflow-hidden rounded-full bg-muted" role="progressbar" aria-valuenow={quotaPct} aria-valuemin={0} aria-valuemax={100} aria-label="Monthly quota used">
            <div
              className={`h-full ${quotaPct >= 90 ? "bg-destructive" : quotaPct >= 70 ? "bg-amber-500" : "bg-primary"}`}
              style={{ width: `${quotaPct}%` }}
            />
          </div>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        {stats.map(([label, value, sub]) => (
          <Card key={label} size="sm">
            <CardHeader>
              <CardTitle className="text-xs font-normal text-muted-foreground">{label}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-semibold tabular-nums">{value}</div>
              {sub && <div className="mt-1 text-xs text-muted-foreground">{sub}</div>}
            </CardContent>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Per day</CardTitle>
        </CardHeader>
        <CardContent>
          {insights.perDay.length === 0 ? (
            <p className="text-sm text-muted-foreground">No AI requests in the last {insights.days} days.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Day (UTC)</TableHead>
                  <TableHead className="w-1/3">Tokens</TableHead>
                  <TableHead className="text-right">Requests</TableHead>
                  <TableHead className="text-right">Prompt</TableHead>
                  <TableHead className="text-right">Completion</TableHead>
                  <TableHead className="text-right">Cached</TableHead>
                  <TableHead className="text-right">Tools</TableHead>
                  <TableHead className="text-right">Est. cost</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {[...insights.perDay].reverse().map((d) => {
                  const total = d.promptTokens + d.completionTokens;
                  return (
                    <TableRow key={d.day}>
                      <TableCell className="font-mono text-xs">{d.day}</TableCell>
                      <TableCell>
                        <div className="h-2 rounded-full bg-muted">
                          <div className="h-full rounded-full bg-primary" style={{ width: `${Math.max(2, (total / maxDay) * 100)}%` }} />
                        </div>
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{d.requests}</TableCell>
                      <TableCell className="text-right tabular-nums">{formatTokens(d.promptTokens)}</TableCell>
                      <TableCell className="text-right tabular-nums">{formatTokens(d.completionTokens)}</TableCell>
                      <TableCell className="text-right tabular-nums">{cacheRate(d.promptTokens, d.cachedTokens)}</TableCell>
                      <TableCell className="text-right tabular-nums">{d.toolCalls}</TableCell>
                      <TableCell className="text-right tabular-nums">{cost(d.cost)}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 xl:grid-cols-2">
        {teamWide && (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Per member</CardTitle>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Member</TableHead>
                    <TableHead className="text-right">Requests</TableHead>
                    <TableHead className="text-right">Tokens</TableHead>
                    <TableHead className="text-right">Cached</TableHead>
                    <TableHead className="text-right">Est. cost</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {insights.byUser.map((u) => (
                    <TableRow key={u.userId ?? "none"}>
                      <TableCell className="max-w-56 truncate">{u.name}</TableCell>
                      <TableCell className="text-right tabular-nums">{u.requests}</TableCell>
                      <TableCell className="text-right tabular-nums">{formatTokens(u.promptTokens + u.completionTokens)}</TableCell>
                      <TableCell className="text-right tabular-nums">{cacheRate(u.promptTokens, u.cachedTokens)}</TableCell>
                      <TableCell className="text-right tabular-nums">{cost(u.cost)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        )}
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Per model</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Model</TableHead>
                  <TableHead className="text-right">Requests</TableHead>
                  <TableHead className="text-right">Tokens</TableHead>
                  <TableHead className="text-right">Avg latency</TableHead>
                  <TableHead className="text-right">Est. cost</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {insights.byModel.map((m) => (
                  <TableRow key={m.model}>
                    <TableCell className="font-mono text-xs">{m.model}</TableCell>
                    <TableCell className="text-right tabular-nums">{m.requests}</TableCell>
                    <TableCell className="text-right tabular-nums">{formatTokens(m.promptTokens + m.completionTokens)}</TableCell>
                    <TableCell className="text-right tabular-nums">{(m.avgLatencyMs / 1000).toFixed(1)}s</TableCell>
                    <TableCell className="text-right tabular-nums">{cost(m.cost)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
