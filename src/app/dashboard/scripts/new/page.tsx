import { requirePermissionPage } from "@/server/modules/teams/context";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ScriptEditor } from "@/components/scripts/script-editor";

export default async function NewScriptPage() {
  await requirePermissionPage("script:manage");

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">New script</CardTitle>
        </CardHeader>
        <CardContent>
          <ScriptEditor />
        </CardContent>
      </Card>
    </div>
  );
}
