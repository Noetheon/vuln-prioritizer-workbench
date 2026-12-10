import type { FindingDetailPublic, FindingExplanationPublic } from "@/api-client"
import {
  arrayRecords,
  objectRecord,
  stringValue,
} from "@/lib/app-errors"
import type { FindingOccurrenceRow } from "./finding-detail-shared"

function enrichOccurrenceWithFindingContext(
  occurrence: FindingOccurrenceRow,
  finding: FindingDetailPublic | null,
): FindingOccurrenceRow {
  if (!finding) {
    return occurrence
  }
  return {
    ...occurrence,
    asset_business_service:
      stringValue(occurrence.asset_business_service) ??
      finding.business_service ??
      occurrence.asset_business_service,
    asset_environment:
      stringValue(occurrence.asset_environment) ??
      finding.asset_environment ??
      occurrence.asset_environment,
    asset_exposure:
      stringValue(occurrence.asset_exposure) ??
      finding.exposure ??
      occurrence.asset_exposure,
    asset_owner:
      stringValue(occurrence.asset_owner) ??
      finding.owner ??
      occurrence.asset_owner,
    target_ref:
      stringValue(occurrence.target_ref) ??
      finding.asset_target_ref ??
      finding.asset_key ??
      finding.asset_name ??
      occurrence.target_ref,
  }
}

export function findingOccurrenceRows(
  finding: FindingDetailPublic | null,
  explanation: FindingExplanationPublic | null,
): FindingOccurrenceRow[] {
  if (finding?.occurrences?.length) {
    return finding.occurrences.map((occurrence) =>
      enrichOccurrenceWithFindingContext(occurrence, finding),
    )
  }
  const explanationPayload = objectRecord(explanation?.explanation)
  const explanationProvenance = objectRecord(explanationPayload.provenance)
  const evidenceRaw = objectRecord(finding?.evidence?.priority_evidence.raw)
  const findingProvenance = objectRecord(
    evidenceRaw.provenance,
  )
  return arrayRecords(
    explanationProvenance.occurrences ?? findingProvenance.occurrences,
  ).map((occurrence, index) =>
    enrichOccurrenceWithFindingContext(
      {
        ...occurrence,
        id: stringValue(occurrence.id) ?? `occurrence-${index + 1}`,
      },
      finding,
    ),
  )
}

export function findingDataQualityRows(
  finding: FindingDetailPublic | null,
  explanation: FindingExplanationPublic | null,
) {
  const flags =
    explanation?.data_quality_flags ??
    finding?.evidence?.priority_evidence.data_quality_flags ??
    arrayRecords(finding?.evidence?.governance?.data_quality?.flags)
  return flags.map((flag, index) => ({
    code: stringValue(flag.code) ?? "data_quality_flag",
    key: [flag.source, flag.code, flag.message, index].join(":"),
    message: stringValue(flag.message) ?? "Data quality flag recorded.",
    severity: stringValue(flag.severity) ?? "info",
    source: stringValue(flag.source) ?? "provider",
  }))
}

export function findingProviderGaps(
  finding: FindingDetailPublic | null,
  explanation: FindingExplanationPublic | null,
) {
  if (!finding) {
    return []
  }
  const providerEvidence = objectRecord(
    explanation?.provider_evidence ??
      finding.evidence?.provider?.provider_evidence,
  )
  const gaps: string[] = []
  if (finding.epss === null || finding.epss === undefined) {
    gaps.push("EPSS missing")
  }
  if (
    finding.cvss_base_score === null ||
    finding.cvss_base_score === undefined
  ) {
    gaps.push("CVSS missing")
  }
  if (Object.keys(providerEvidence).length === 0) {
    gaps.push("Provider evidence missing")
  }
  return gaps
}
