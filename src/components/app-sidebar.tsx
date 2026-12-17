"use client"

import * as React from "react"

import { NavDocuments } from "@/components/nav-documents"
import { NavMain } from "@/components/nav-main"
import { NavSecondary } from "@/components/nav-secondary"
import { NavUser } from "@/components/nav-user"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
} from "@/components/ui/sidebar"
import {
  TeamSwitcher,
  type TeamOption,
} from "@/components/teams/team-switcher"
import {
  LayoutDashboardIcon,
  ServerIcon,
  TerminalIcon,
  ScrollTextIcon,
  ShieldCheckIcon,
  UsersIcon,
  ActivityIcon,
  KeyRoundIcon,
  KeySquareIcon,
  Settings2Icon,
  CircleHelpIcon,
  SearchIcon,
  RadioTowerIcon,
  SparklesIcon,
  ClockIcon,
  BellIcon,
  CodeIcon,
  ListChecksIcon,
  FileCodeIcon,
  StampIcon,
  PackageCheckIcon,
  CloudDownloadIcon,
  BookOpenIcon,
  CalendarClockIcon,
  BrickWallIcon,
  WrenchIcon,
  ShieldAlertIcon,
} from "lucide-react"

const navMain = [
  {
    title: "Overview",
    url: "/dashboard",
    icon: <LayoutDashboardIcon />,
    permission: "device:read",
  },
  {
    title: "Devices",
    url: "/dashboard/devices",
    icon: <ServerIcon />,
    permission: "device:read",
  },
  {
    title: "Console",
    url: "/dashboard/console",
    icon: <TerminalIcon />,
    permission: "command:read",
  },
  {
    title: "Patches",
    url: "/dashboard/patches",
    icon: <PackageCheckIcon />,
    permission: "device:read",
  },
  {
    title: "Vulnerabilities",
    url: "/dashboard/vulnerabilities",
    icon: <ShieldAlertIcon />,
    permission: "device:read",
  },
  {
    title: "Firewall",
    url: "/dashboard/firewall",
    icon: <BrickWallIcon />,
    permission: "device:read",
  },
  {
    title: "SSH keys",
    url: "/dashboard/ssh-keys",
    icon: <KeySquareIcon />,
    permission: "device:read",
  },
  {
    title: "Agent updates",
    url: "/dashboard/updates",
    icon: <CloudDownloadIcon />,
    permission: "device:read",
  },
  {
    title: "Approvals",
    url: "/dashboard/approvals",
    icon: <StampIcon />,
    permission: "command:read",
  },
  {
    title: "Alerts",
    url: "/dashboard/alerts",
    icon: <BellIcon />,
    permission: "device:read",
  },
  {
    title: "Maintenance",
    url: "/dashboard/maintenance",
    icon: <WrenchIcon />,
    permission: "device:read",
  },
  {
    title: "Compliance",
    url: "/dashboard/compliance",
    icon: <ListChecksIcon />,
    permission: "device:read",
  },
  {
    title: "Scripts",
    url: "/dashboard/scripts",
    icon: <FileCodeIcon />,
    permission: "command:read",
  },
  {
    title: "Schedules",
    url: "/dashboard/schedules",
    icon: <ClockIcon />,
    permission: "command:read",
  },
  {
    title: "AI console",
    url: "/dashboard/ai",
    icon: <SparklesIcon />,
    permission: "ai:use",
  },
  {
    title: "Audit log",
    url: "/dashboard/history",
    icon: <ScrollTextIcon />,
    permission: "audit:read",
  },
  {
    title: "Team",
    url: "/dashboard/team",
    icon: <UsersIcon />,
    permission: "team:read",
  },
]

// NavMain highlights by prefix, so nested pages live here instead.

const documents = [
  {
    name: "Fleet health",
    url: "/dashboard",
    icon: <ActivityIcon />,
    permission: "device:read",
  },
  {
    name: "Enrollment tokens",
    url: "/dashboard/devices",
    icon: <KeyRoundIcon />,
    permission: "device:create",
  },
  {
    name: "Broadcast groups",
    url: "/dashboard/devices/groups",
    icon: <RadioTowerIcon />,
    permission: "device:read",
  },
  {
    name: "AI tasks",
    url: "/dashboard/ai/tasks",
    icon: <CalendarClockIcon />,
    permission: "ai:automate",
  },
  {
    name: "Runbooks",
    url: "/dashboard/ai/runbooks",
    icon: <BookOpenIcon />,
    permission: "ai:use",
  },
  {
    name: "Roles & permissions",
    url: "/dashboard/team/roles",
    icon: <ShieldCheckIcon />,
    permission: "team:manage_roles",
  },
  {
    name: "API tokens",
    url: "/dashboard/team/api-tokens",
    icon: <CodeIcon />,
    permission: "api_token:manage",
  },
  {
    name: "Security & 2FA",
    url: "/dashboard/security",
    icon: <ShieldCheckIcon />,
  },
  {
    name: "Team settings",
    url: "/dashboard/team/settings",
    icon: <Settings2Icon />,
    permission: "team:read",
  },
]

const navSecondary = [
  { title: "Get Help", url: "#", icon: <CircleHelpIcon /> },
  { title: "Search", url: "#", icon: <SearchIcon /> },
]

export function AppSidebar({
  user,
  team,
  teams,
  permissions,
  pendingApprovals = 0,
  ...props
}: React.ComponentProps<typeof Sidebar> & {
  user: { name: string; email: string; avatar: string }
  team: { id: string; name: string; slug: string; isPersonal: boolean }
  teams: TeamOption[]
  permissions: string[]
  /** Requests this member could decide; shown as a badge on Approvals. */
  pendingApprovals?: number
}) {
  const granted = new Set(permissions)
  // Nav mirrors the permission model: a link is only shown when the member
  // can actually use the page behind it.
  const visibleMain = navMain
    .filter((item) => !item.permission || granted.has(item.permission))
    .map((item) =>
      item.url === "/dashboard/approvals" && pendingApprovals > 0
        ? { ...item, badge: pendingApprovals }
        : item,
    )
  const visibleDocs = documents.filter(
    (item) => !item.permission || granted.has(item.permission),
  )

  return (
    <Sidebar collapsible="offcanvas" {...props}>
      <SidebarHeader>
        <TeamSwitcher teams={teams} activeTeamId={team.id} />
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={visibleMain} canCreate={granted.has("device:create")} />
        <NavDocuments items={visibleDocs} />
        <NavSecondary items={navSecondary} className="mt-auto" />
      </SidebarContent>
      <SidebarFooter>
        <NavUser user={user} />
      </SidebarFooter>
    </Sidebar>
  )
}
