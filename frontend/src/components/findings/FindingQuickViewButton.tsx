import { Eye } from "lucide-react"
import type { FindingPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { findingActionLabel } from "./FindingsDataTableModel"

export function FindingQuickViewButton({
  finding,
  onOpenSheet,
  mobile = false,
}: {
  finding: FindingPublic
  onOpenSheet: (finding: FindingPublic) => void
  mobile?: boolean
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          aria-haspopup="dialog"
          aria-label={`Quick view ${findingActionLabel(finding)}`}
          className={
            mobile
              ? "finding-view-action"
              : "vpw-table-action-button finding-view-action"
          }
          data-finding-preview={finding.id}
          onClick={() => onOpenSheet(finding)}
          size={mobile ? "default" : "icon-sm"}
          type="button"
          variant={mobile ? "ghost" : "outline"}
        >
          <Eye aria-hidden="true" size={16} />
        </Button>
      </TooltipTrigger>
      <TooltipContent side="left">Quick view</TooltipContent>
    </Tooltip>
  )
}
