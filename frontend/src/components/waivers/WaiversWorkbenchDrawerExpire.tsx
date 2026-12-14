import { ShieldAlert } from "lucide-react"

import type { WaiverPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import { VpwPanel, VpwSectionHeader, VpwStatusBanner } from "@/components/vpw"
import {
  type WaiversWorkbenchProps,
  waiverScopeLabel,
} from "./waivers-workbench-model"

export function WaiverExpireContent({
  onCancel,
  onExpireWaiver,
  waiver,
  waiverActionLoading,
}: {
  onCancel: () => void
  onExpireWaiver: WaiversWorkbenchProps["onExpireWaiver"]
  waiver: WaiverPublic
  waiverActionLoading: boolean
}) {
  return (
    <VpwPanel className="flex flex-col gap-4 p-5">
      <VpwSectionHeader title={waiverScopeLabel(waiver)} />
      <VpwStatusBanner inline title="Effect of expiry" tone="critical">
        Matching findings lose their accepted-risk status. The decision stays in
        the history.
      </VpwStatusBanner>
      <div className="flex flex-wrap gap-2">
        <Button
          aria-busy={waiverActionLoading}
          disabled={waiverActionLoading}
          onClick={() => onExpireWaiver(waiver)}
          type="button"
          variant="destructive"
        >
          <ShieldAlert aria-hidden="true" />
          Expire acceptance
        </Button>
        <Button
          disabled={waiverActionLoading}
          onClick={onCancel}
          type="button"
          variant="outline"
        >
          Cancel
        </Button>
      </div>
    </VpwPanel>
  )
}
