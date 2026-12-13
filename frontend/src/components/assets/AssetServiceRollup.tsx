import { VpwDataTable, type VpwDataTableColumn } from "../vpw"
import type { ServiceRollup } from "./asset-model"
import { formatLabel } from "../../lib/ui-copy"
import { Button } from "../ui/button"

export function AssetServiceRollup({
  serviceRollups,
  onGroup,
}: {
  serviceRollups: ServiceRollup[]
  onGroup: (id: string) => void
}) {
  const columns: VpwDataTableColumn<ServiceRollup>[] = [
    {
      id: "service",
      header: "Service",
      cell: (group) => (
        <Button
          type="button"
          variant="link"
          className="h-auto whitespace-normal break-all px-0 text-left underline"
          aria-label={
            group.id
              ? `Filter by service ${group.id}`
              : "Filter assets without a service"
          }
          onClick={() => onGroup(group.id)}
        >
          {group.id || "No service assigned"}
        </Button>
      ),
    },
    {
      id: "owner",
      header: "Owners",
      className: "whitespace-normal break-words",
      cell: (group) => group.owner,
    },
    {
      id: "exposure",
      header: "Exposure",
      className: "whitespace-normal",
      cell: (group) =>
        group.exposure
          .split(", ")
          .map((item) => formatLabel(item))
          .join(", "),
    },
    { id: "assets", header: "Assets", cell: (group) => group.assetCount },
    {
      id: "high",
      header: "High or critical assets",
      ariaSort: "descending",
      cell: (group) => group.criticalAssets,
    },
    {
      id: "findings",
      header: "Linked findings",
      cell: (group) => group.findings ?? "Unavailable",
    },
  ]
  return (
    <div className="grid min-w-0 gap-2">
      <h2 className="font-semibold">Assets by service</h2>
      <p className="text-sm text-muted-foreground">
        Sorted by high or critical assets, then by linked findings, highest
        first.
      </p>
      <VpwDataTable
        caption="Assets by service"
        columns={columns}
        data={serviceRollups}
        density="compact"
        getRowKey={(group) => `service-${group.id}`}
        minWidth="820px"
      />
    </div>
  )
}
