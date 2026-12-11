import { Badge } from "@/components/ui/badge";
import { parseScriptHeader } from "@/lib/scripts";

/**
 * One-line command for history tables. A saved-script run shows as the script
 * name and version rather than its shell wrapper; the full text stays in the
 * tooltip.
 */
export function CommandText({ command }: { command: string }) {
  const script = parseScriptHeader(command);
  if (!script) {
    return <code className="block truncate font-mono text-xs">{command}</code>;
  }
  return (
    <span className="flex min-w-0 items-center gap-1.5" title={command}>
      <Badge variant="outline">script</Badge>
      <code className="truncate font-mono text-xs">
        {script.name} v{script.version}
      </code>
    </span>
  );
}
