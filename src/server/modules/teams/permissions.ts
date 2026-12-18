/**
 * Permission catalogue.
 *
 * Permissions are plain slugs stored on a Role. Keeping them as data (rather
 * than hard-coded role checks) is what lets an admin compose arbitrary roles
 * without a code change.
 */

export const PERMISSIONS = [
  // Fleet
  "device:read",
  "device:create",
  "device:update",
  "device:delete",
  "device:revoke",
  "device:rotate_credential",
  "device:manage_integrity",
  "device:manage_network",
  "device:read_logs",
  "compliance:manage",
  "maintenance:manage",
  "vuln:manage",
  // Execution
  "command:read",
  "command:execute",
  "command:approve",
  "file:transfer",
  "device:update_agent",
  "terminal:open",
  "script:manage",
  "device:patch",
  "firewall:manage",
  "host_access:manage",
  // Assistance
  "ai:use",
  "ai:manage_memory",
  "ai:automate",
  "ai:manage_runbooks",
  // Governance
  "audit:read",
  "terminal:read_transcripts",
  "team:read",
  "team:manage_members",
  "team:manage_roles",
  "team:manage_settings",
  "api_token:manage",
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export const PERMISSION_SET = new Set<string>(PERMISSIONS);

export function isPermission(value: string): value is Permission {
  return PERMISSION_SET.has(value);
}

export interface PermissionMeta {
  key: Permission;
  group: string;
  label: string;
  description: string;
  /** Marks permissions that grant destructive or privilege-granting power. */
  sensitive?: boolean;
}

export const PERMISSION_CATALOGUE: PermissionMeta[] = [
  {
    key: "device:read",
    group: "Devices",
    label: "View devices",
    description: "See the device list, status and resource metrics.",
  },
  {
    key: "device:create",
    group: "Devices",
    label: "Enroll devices",
    description: "Generate enrollment tokens and add new devices.",
  },
  {
    key: "device:update",
    group: "Devices",
    label: "Edit devices",
    description: "Rename devices and change their group.",
  },
  {
    key: "device:revoke",
    group: "Devices",
    label: "Revoke credentials",
    description: "Disconnect a device and invalidate its broker credentials.",
    sensitive: true,
  },
  {
    key: "device:rotate_credential",
    group: "Devices",
    label: "Rotate credentials",
    description:
      "Replace a device's broker password, for one device or the whole team. The device stays connected through the change.",
  },
  {
    key: "device:manage_integrity",
    group: "Devices",
    label: "Accept agent integrity changes",
    description:
      "Accept a device's current agent binary, unit files and configuration as its new baseline, clearing a tamper suspicion. Seeing the state only needs View devices.",
    sensitive: true,
  },
  {
    key: "device:manage_network",
    group: "Devices",
    label: "Restrict device addresses",
    description:
      "Choose which source addresses each device's credential works from, and the team default. A wrong list disconnects the device.",
    sensitive: true,
  },
  {
    key: "device:read_logs",
    group: "Devices",
    label: "Read device logs",
    description:
      "Query and live-follow the systemd journal and files under /var/log on team devices. Read-only, but logs often hold secrets. Each read is audited with its filters. The AI assistant also needs the team's log access setting.",
    sensitive: true,
  },
  {
    key: "device:delete",
    group: "Devices",
    label: "Delete devices",
    description: "Permanently remove a device along with its history.",
    sensitive: true,
  },
  {
    key: "compliance:manage",
    group: "Devices",
    label: "Manage compliance rules",
    description:
      "Declare how hosts should look and edit those checks. Seeing the results only needs View devices.",
  },
  {
    key: "maintenance:manage",
    group: "Devices",
    label: "Manage maintenance windows",
    description:
      "Create, edit and end maintenance windows. A window can silence alerts on the devices it covers and lets maintenance-only schedules and rollouts run there. Every change is audited; seeing windows only needs View devices.",
    sensitive: true,
  },
  {
    key: "vuln:manage",
    group: "Devices",
    label: "Manage vulnerabilities",
    description:
      "Accept the risk of an advisory (ignore it on a device or team-wide, with a reason and optional expiry) and request rescans. Seeing findings only needs View devices; upgrading packages needs Install updates.",
  },
  {
    key: "command:read",
    group: "Commands",
    label: "View command history",
    description: "Read past commands and their output.",
  },
  {
    key: "command:execute",
    group: "Commands",
    label: "Run commands",
    description: "Execute shell commands as root on team devices.",
    sensitive: true,
  },
  {
    key: "command:approve",
    group: "Commands",
    label: "Approve commands",
    description:
      "Approve or reject commands held by the team's approval policy. Nobody can approve their own request.",
    sensitive: true,
  },
  {
    key: "file:transfer",
    group: "Commands",
    label: "Transfer files",
    description:
      "Copy files to and from team devices. Files are written as root, anywhere on the host.",
    sensitive: true,
  },
  {
    key: "device:update_agent",
    group: "Commands",
    label: "Update agents",
    description:
      "Install a newer signed agent release on team devices. Only releases signed with the operator's key are accepted.",
    sensitive: true,
  },
  {
    key: "terminal:open",
    group: "Commands",
    label: "Open terminals",
    description:
      "Open an interactive root shell on team devices. Screen output is recorded.",
    sensitive: true,
  },
  {
    key: "script:manage",
    group: "Commands",
    label: "Manage scripts",
    description:
      "Create, edit and archive saved scripts. Anyone who can run commands can run them, so editing a script changes what they execute as root.",
    sensitive: true,
  },
  {
    key: "device:patch",
    group: "Commands",
    label: "Install updates",
    description:
      "Install pending security or all package updates on team devices, now or on a schedule. The install command is fixed by Zenstier, not typed.",
    sensitive: true,
  },
  {
    key: "firewall:manage",
    group: "Commands",
    label: "Manage firewalls",
    description:
      "Change ufw rules and policies, enable or disable the firewall, and ban, unban and configure fail2ban on team devices. Each change is a script Zenstier builds from validated values. Viewing firewall state needs only View devices.",
    sensitive: true,
  },
  {
    key: "host_access:manage",
    group: "Commands",
    label: "Manage SSH keys and accounts",
    description:
      "Add and revoke SSH authorized keys and lock or unlock local accounts on team devices. Adding a key grants login to that account, root included. Each change is a script Zenstier builds from validated values. Viewing keys, accounts and sudo rights needs only View devices.",
    sensitive: true,
  },
  {
    key: "ai:use",
    group: "Commands",
    label: "Use the AI console",
    description:
      "Ask the assistant to investigate with read-only tools, draft commands and explain output. It can only propose; running still needs Run commands, and the approval policy applies.",
  },
  {
    key: "ai:manage_memory",
    group: "Commands",
    label: "Edit team AI memory",
    description:
      "Add, edit and delete the notes the assistant is given in every conversation in this team, and accept notes it saved. Anything written there steers what it proposes to everyone.",
    sensitive: true,
  },
  {
    key: "ai:automate",
    group: "Commands",
    label: "Automate the assistant",
    description:
      "Create scheduled AI tasks and turn on AI investigation for alert rules. Both run unattended with your own permissions and can post results to the team's alert channels. They only read and propose; nothing runs without a human.",
    sensitive: true,
  },
  {
    key: "ai:manage_runbooks",
    group: "Commands",
    label: "Manage runbooks",
    description:
      "Write, edit and delete team runbooks, and accept or reject runbooks the assistant drafted. Accepted runbooks are given to the assistant for everyone in the team.",
    sensitive: true,
  },
  {
    key: "audit:read",
    group: "Governance",
    label: "View audit log",
    description: "Read the record of who did what, and when.",
  },
  {
    key: "terminal:read_transcripts",
    group: "Governance",
    label: "Read terminal recordings",
    description:
      "Replay and download what root shells printed in recorded terminal sessions, including any secrets shown on screen, and let the assistant read them. Each view is audited. Seeing that a session happened only needs View audit log.",
    sensitive: true,
  },
  {
    key: "team:read",
    group: "Governance",
    label: "View team",
    description: "See team members and their roles.",
  },
  {
    key: "team:manage_members",
    group: "Governance",
    label: "Manage members",
    description: "Invite, remove and reassign the roles of team members.",
    sensitive: true,
  },
  {
    key: "team:manage_roles",
    group: "Governance",
    label: "Manage roles",
    description: "Create and edit roles and the permissions they grant.",
    sensitive: true,
  },
  {
    key: "team:manage_settings",
    group: "Governance",
    label: "Manage team settings",
    description: "Rename the team and change team-wide settings.",
    sensitive: true,
  },
  {
    key: "api_token:manage",
    group: "Governance",
    label: "Manage API tokens",
    description:
      "Create and revoke tokens for the REST API. A token can never hold a permission its creator lacks.",
    sensitive: true,
  },
];

export const PERMISSION_GROUPS = [
  "Devices",
  "Commands",
  "Governance",
] as const;

/**
 * Roles seeded into every new team.
 *
 * `rank` decides authority: a member can never edit, remove or out-rank
 * someone whose role ranks at or above their own.
 */
export interface SystemRoleSpec {
  name: string;
  description: string;
  rank: number;
  permissions: Permission[];
}

export const OWNER_ROLE = "Owner";

export const SYSTEM_ROLES: SystemRoleSpec[] = [
  {
    name: OWNER_ROLE,
    description: "Full control, including team settings and membership.",
    rank: 100,
    permissions: [...PERMISSIONS],
  },
  {
    name: "Admin",
    description: "Manages devices, members and roles, but not team settings.",
    rank: 80,
    permissions: PERMISSIONS.filter(
      (p) => p !== "team:manage_settings",
    ) as Permission[],
  },
  {
    name: "Operator",
    description: "Runs commands and enrolls devices. Cannot manage the team.",
    rank: 50,
    permissions: [
      "device:read",
      "device:create",
      "device:update",
      "command:read",
      "command:execute",
      "file:transfer",
      "script:manage",
      "device:patch",
      "ai:use",
      "audit:read",
      "team:read",
    ],
  },
  {
    name: "Viewer",
    description: "Read-only access to devices, history and the audit log (not terminal recordings).",
    rank: 10,
    permissions: ["device:read", "command:read", "audit:read", "team:read"],
  },
];

export function groupedCatalogue() {
  return PERMISSION_GROUPS.map((group) => ({
    group,
    items: PERMISSION_CATALOGUE.filter((p) => p.group === group),
  }));
}
