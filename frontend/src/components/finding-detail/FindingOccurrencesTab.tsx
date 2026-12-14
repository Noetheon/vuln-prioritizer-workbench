import type { FindingOccurrenceRow } from "./finding-detail-model"
import { FindingOccurrencesPanel } from "./FindingOccurrencesPanel"

export type FindingOccurrencesTabProps = {
  occurrences: readonly FindingOccurrenceRow[]
}

export function FindingOccurrencesTab({
  occurrences,
}: FindingOccurrencesTabProps) {
  return (
    <section
      aria-label="Affected occurrences"
      className="finding-occurrences-tab-layout"
    >
      <FindingOccurrencesPanel occurrences={occurrences} />
    </section>
  )
}
