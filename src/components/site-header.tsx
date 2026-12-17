"use client"

import { usePathname } from "next/navigation"

import { Separator } from "@/components/ui/separator"
import { SidebarTrigger } from "@/components/ui/sidebar"
import { useEventStream } from "@/components/realtime/event-stream"

const TITLES: Record<string, string> = {
  "/dashboard": "Overview",
  "/dashboard/devices": "Devices",
  "/dashboard/console": "Console",
  "/dashboard/approvals": "Approvals",
  "/dashboard/patches": "Patches",
  "/dashboard/vulnerabilities": "Vulnerabilities",
  "/dashboard/firewall": "Firewall",
  "/dashboard/ssh-keys": "SSH keys",
  "/dashboard/updates": "Agent updates",
  "/dashboard/security": "Security",
  "/dashboard/alerts": "Alerts",
  "/dashboard/maintenance": "Maintenance",
  "/dashboard/compliance": "Compliance",
  "/dashboard/schedules": "Schedules",
  "/dashboard/ai": "AI console",
  "/dashboard/ai/usage": "AI usage",
  "/dashboard/ai/tasks": "AI tasks",
  "/dashboard/ai/runbooks": "Runbooks",
  "/dashboard/history": "Audit log",
  "/dashboard/team": "Team",
  "/dashboard/team/roles": "Roles & permissions",
  "/dashboard/team/settings": "Team settings",
  "/dashboard/team/api-tokens": "API tokens",
  "/dashboard/devices/groups": "Broadcast groups",
  "/dashboard/scripts": "Scripts",
  "/dashboard/scripts/new": "New script",
}

export function SiteHeader() {
  const pathname = usePathname()
  const { connected } = useEventStream()
  const title =
    TITLES[pathname] ??
    (pathname.startsWith("/dashboard/devices/")
      ? "Device"
      : pathname.startsWith("/dashboard/scripts/")
        ? "Script"
        : pathname.startsWith("/dashboard/terminals/")
          ? "Terminal recording"
          : "Dashboard")

  return (
    <header className="flex h-(--header-height) shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-(--header-height)">
      <div className="flex w-full items-center gap-1 px-4 lg:gap-2 lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <Separator
          orientation="vertical"
          className="mx-2 h-4 data-vertical:self-auto"
        />
        <h1 className="text-base font-medium">{title}</h1>
        <div className="ml-auto flex items-center gap-2 text-xs text-muted-foreground">
          <span
            className={`size-1.5 rounded-full ${
              connected ? "bg-emerald-500" : "bg-muted-foreground/40"
            }`}
          />
          {connected ? "Live" : "Reconnecting"}
        </div>
      </div>
    </header>
  )
}
