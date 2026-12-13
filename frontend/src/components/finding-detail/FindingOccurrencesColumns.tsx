import type { VpwDataTableColumn } from "@/components/vpw"
import { joinedValues, stringValue } from "@/lib/app-errors"
import { formatLabel as labelize, optionalText } from "@/lib/ui-copy"

import type { FindingOccurrenceRow } from "./finding-detail-model"

export function buildFindingOccurrenceColumns(): readonly VpwDataTableColumn<FindingOccurrenceRow>[] {
  return [
    {
      header: "Component",
      id: "component",
      width: "29%",
      cell: (row) => (
        <div className="vpw-table-cell-stack">
          <strong>{optionalText(stringValue(row.component_name))}</strong>
          {row.component_version ? <span>{row.component_version}</span> : null}
          {row.purl ? (
            <small className="vpw-table-subtext font-mono">
              <span className="sr-only">Package / PURL </span>
              {row.purl}
            </small>
          ) : null}
        </div>
      ),
    },
    {
      header: "Asset / Owner",
      id: "asset",
      width: "29%",
      cell: (row) => (
        <div className="vpw-table-cell-stack">
          <strong>{optionalText(stringValue(row.target_ref))}</strong>
          {row.asset_business_service ? (
            <span>{row.asset_business_service}</span>
          ) : null}
          <span>{stringValue(row.asset_owner) ?? "Unassigned"}</span>
          {row.asset_environment || row.asset_exposure ? (
            <small className="vpw-table-subtext">
              <span className="sr-only">Environment / Exposure </span>
              {joinedValues(
                [row.asset_environment, row.asset_exposure]
                  .filter(Boolean)
                  .map((value) => labelize(stringValue(value))),
              )}
            </small>
          ) : null}
        </div>
      ),
    },
    {
      cell: (occurrence) => {
        const fixVersions =
          Array.isArray(occurrence.fix_versions) &&
          occurrence.fix_versions.length > 0
            ? occurrence.fix_versions.join(", ")
            : stringValue(occurrence.fix_version)

        if (
          !fixVersions &&
          !stringValue(occurrence.vex_status) &&
          !stringValue(occurrence.vex_justification)
        ) {
          return <span className="text-muted-foreground">Not supplied</span>
        }
        const vexLabel = optionalText(
          stringValue(occurrence.vex_status)
            ? labelize(stringValue(occurrence.vex_status))
            : stringValue(occurrence.vex_justification),
        )
        return (
          <div className="flex flex-col gap-0.5">
            <span className="font-medium">{`Fix: ${optionalText(fixVersions)}`}</span>
            <small className="vpw-table-subtext">{`VEX: ${vexLabel}`}</small>
          </div>
        )
      },
      header: "Fix / VEX",
      id: "fix",
      width: "20%",
    },
    {
      header: "Source",
      id: "source",
      width: "22%",
      cell: (row) => {
        const source = stringValue(row.source_format) ?? stringValue(row.source)
        const tool = stringValue(row.scanner)
        const reference =
          stringValue(row.source_record_id) ?? stringValue(row.raw_reference)
        const severity = stringValue(row.raw_severity)
        const details = [
          source && tool !== source ? tool : null,
          severity,
        ].filter(Boolean)
        return (
          <div className="vpw-table-cell-stack">
            <span className="font-medium">{optionalText(source ?? tool)}</span>
            {reference ? (
              <span className="vpw-table-subtext font-mono">{reference}</span>
            ) : null}
            {details.length > 0 ? (
              <small className="vpw-table-subtext">{details.join(" · ")}</small>
            ) : null}
          </div>
        )
      },
    },
  ]
}
