import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast, errMsg } from "@/components/Toast";
import { getFlowSettings, setFlowSettings, type FlowSettings } from "@/lib/flow";

/// This device's teamwork settings (stored under `flow` in settings.json):
/// the review queue limit and note, working notes in agent context, and the
/// experimental automatic assignment. Workers and ligus serve use the
/// defaults. Returns the settings (undefined while loading) and a patcher.
export function useDeviceWorkSettings(): [FlowSettings | undefined, (patch: Partial<FlowSettings>) => void] {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["flow-settings"], queryFn: getFlowSettings });
  const save = useMutation({
    mutationFn: (next: FlowSettings) => setFlowSettings(next),
    onSuccess: (s) => qc.setQueryData(["flow-settings"], s),
    onError: (e) => toast.error(`Couldn't save: ${errMsg(e)}`),
  });
  const s = q.data;
  return [s, (patch) => s && save.mutate({ ...s, ...patch })];
}

/// The experimental switch: on is "live"; "off" and an old stored "shadow"
/// are both off.
export const assignmentOn = (s: FlowSettings) => s.routeMode === "live";
