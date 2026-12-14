import {
  VpwBadge,
  VpwDataTable,
  VpwSurface,
  VpwSurfaceBody,
  VpwSurfaceHeader,
  VpwSurfaceTitle,
} from "@/components/vpw"
import { stringValue } from "@/lib/app-errors"
import type { FindingOccurrenceRow } from "./finding-detail-model"
import { buildFindingOccurrenceColumns } from "./FindingOccurrencesColumns"

type FindingOccurrencesPanelProps = {
  occurrences: readonly FindingOccurrenceRow[]
}

export function FindingOccurrencesPanel({
  occurrences,
}: FindingOccurrencesPanelProps) {
  return (
    <VpwSurface
      role="region"
      aria-label="Scanner occurrences"
      className="finding-tab-card finding-occurrences-card"
    >
      <VpwSurfaceHeader>
        <div className="finding-card-heading">
          <VpwSurfaceTitle>Affected components and assets</VpwSurfaceTitle>
          <VpwBadge tone="info">
            {occurrences.length} source{" "}
            {occurrences.length === 1 ? "row" : "rows"}
          </VpwBadge>
        </div>
      </VpwSurfaceHeader>
      <VpwSurfaceBody>
        {occurrences.length > 0 ? (
          <VpwDataTable
            caption="Occurrences table"
            className="finding-occurrences-table"
            columns={buildFindingOccurrenceColumns()}
            data={occurrences}
            getRowKey={(occurrence, index) =>
              stringValue(occurrence.id) ?? `occurrence-${index + 1}`
            }
            minWidth="0"
            tableClassName="table-fixed"
            variant="detail"
          />
        ) : (
          <p className="text-sm text-muted-foreground">
            No source occurrences have been recorded for this finding.
          </p>
        )}
      </VpwSurfaceBody>
    </VpwSurface>
  )
}
