import type { FindingDetailRow } from "./finding-detail-model"
import {
  FindingDataQualityPanel,
  type FindingDataQualityRow,
} from "./FindingDataQualityPanel"
import { FindingEvidenceSummaryGrid } from "./FindingEvidenceSummaryGrid"

export type FindingEvidenceTabProps = {
  dataQualityRows: readonly FindingDataQualityRow[]
  evidenceRows: readonly FindingDetailRow[]
}

export function FindingEvidenceTab({
  dataQualityRows,
  evidenceRows,
}: FindingEvidenceTabProps) {
  return (
    <section
      aria-label="Evidence workspace"
      className="finding-evidence-tab-layout"
    >
      <FindingEvidenceSummaryGrid evidenceRows={evidenceRows} />
      <FindingDataQualityPanel dataQualityRows={dataQualityRows} />
    </section>
  )
}
