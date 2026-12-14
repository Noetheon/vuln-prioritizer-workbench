import { Link } from "@/lib/router"
import { Upload } from "lucide-react"
import { useEffect, useMemo, useRef, useState } from "react"
import { Button } from "@/components/ui/button"
import {
  VpwDataTable,
  VpwEmptyState,
  VpwPanel,
  VpwSelectionCard,
} from "@/components/vpw"
import {
  contextSupportLabel,
  supportedImportCategories,
  type SupportedFormat,
} from "@/lib/import-format-metadata"
import { importFormatUrlSearch } from "@/workbench/import-route-search"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import { buildSupportedFormatColumns } from "./SupportedFormatsColumns"
import { SupportedFormatDetailPanel } from "./SupportedFormatDetailPanel"
import { SupportedFormatsFilters } from "./SupportedFormatsFilters"
import type { ImportsWorkbenchProps } from "./imports-workbench-model"
import {
  filterSupportedFormats,
  projectSearchString,
  type CategoryFilter,
} from "./supported-formats-route-model"

export function SupportedFormatsRoute({
  selectedProjectId,
  supportedFormats,
}: ImportsWorkbenchProps) {
  const [query, setQuery] = useState("")
  const [category, setCategory] = useState<CategoryFilter>("all")
  const detail = useRef<HTMLDivElement>(null)
  const [selectedInputType, setSelectedInputType] = useState(
    supportedFormats[0]?.inputType ?? "",
  )
  const filteredFormats = useMemo(
    () => filterSupportedFormats(supportedFormats, query, category),
    [category, query, supportedFormats],
  )
  const categories = useMemo(
    () => supportedImportCategories(supportedFormats),
    [supportedFormats],
  )
  const selectedFormat =
    filteredFormats.find((format) => format.inputType === selectedInputType) ??
    null

  useEffect(() => {
    if (filteredFormats.length === 0) return
    if (
      filteredFormats.some((format) => format.inputType === selectedInputType)
    ) {
      return
    }
    setSelectedInputType(filteredFormats[0].inputType)
  }, [filteredFormats, selectedInputType])

  function showFormat(inputType: SupportedFormat["inputType"]) {
    setSelectedInputType(inputType)
    requestAnimationFrame(() => {
      detail.current?.focus({ preventScroll: true })
      detail.current?.scrollIntoView({ block: "nearest" })
    })
  }

  const projectSearch = selectedProjectRouteSearch(selectedProjectId)
  const newImportSearch = selectedFormat
    ? importFormatUrlSearch(
        projectSearchString(selectedProjectId),
        selectedFormat.inputType,
      )
    : projectSearch
  const columns = buildSupportedFormatColumns({
    onSelectInputType: showFormat,
    selectedInputType,
  })

  return (
    <div className="imports-page-shell vpw-page-stack w-full min-w-0">
      <div className="flex flex-wrap justify-end gap-2">
        <Button asChild variant="outline">
          <Link search={projectSearch} to="/imports">
            Back to imports
          </Link>
        </Button>
        {selectedFormat ? (
          <Button asChild>
            <Link search={newImportSearch} to="/imports/new">
              <Upload aria-hidden="true" data-icon="inline-start" />
              New import
            </Link>
          </Button>
        ) : (
          <Button disabled>
            <Upload aria-hidden="true" data-icon="inline-start" />
            New import
          </Button>
        )}
      </div>

      <div className="grid gap-4 min-[1750px]:grid-cols-[minmax(0,1fr)_380px]">
        <VpwPanel className="flex min-w-0 flex-col gap-4">
          <SupportedFormatsFilters
            categories={categories}
            category={category}
            onCategoryChange={setCategory}
            onQueryChange={setQuery}
            query={query}
          />
          {filteredFormats.length > 0 ? (
            <>
              <SupportedFormatsMobileList
                formats={filteredFormats}
                onSelectInputType={showFormat}
                selectedInputType={selectedInputType}
              />
              <VpwDataTable
                caption="Supported import formats"
                className="hidden min-[62.5rem]:block"
                columns={columns}
                data={filteredFormats}
                density="compact"
                getRowClassName={(format) =>
                  format.inputType === selectedInputType
                    ? "vpw-table-row--selected"
                    : undefined
                }
                getRowKey={(format) => format.inputType}
                minWidth="870px"
                mobileCards={false}
              />
            </>
          ) : (
            <VpwEmptyState
              action={
                <Button
                  onClick={() => {
                    setQuery("")
                    setCategory("all")
                  }}
                  type="button"
                  variant="outline"
                >
                  Clear search
                </Button>
              }
              description="Try another search or clear filters."
              title={`No supported format matches${query.trim() ? ` "${query.trim()}"` : " your filters"}.`}
            />
          )}
        </VpwPanel>
        {selectedFormat ? (
          <div ref={detail} tabIndex={-1} className="min-w-0 rounded-lg">
            <SupportedFormatDetailPanel
              format={selectedFormat}
              projectId={selectedProjectId}
            />
          </div>
        ) : null}
      </div>
    </div>
  )
}

function SupportedFormatsMobileList({
  formats,
  onSelectInputType,
  selectedInputType,
}: {
  formats: readonly SupportedFormat[]
  onSelectInputType: (inputType: SupportedFormat["inputType"]) => void
  selectedInputType: SupportedFormat["inputType"]
}) {
  return (
    <section
      aria-label="Supported import formats mobile list"
      className="grid gap-2 sm:grid-cols-2 min-[62.5rem]:hidden"
    >
      {formats.map((format) => (
        <VpwSelectionCard
          checked={format.inputType === selectedInputType}
          key={format.inputType}
          meta={
            <span className="flex flex-wrap gap-x-2 gap-y-1">
              <span>{format.categoryLabel}</span>
              <span aria-hidden="true">/</span>
              <span>{format.extensions.join(", ")}</span>
            </span>
          }
          onClick={() => onSelectInputType(format.inputType)}
          title={format.label}
        >
          <span className="grid gap-1">
            <span>{format.bestFor}</span>
            <span className="text-xs text-[var(--vpw-text-muted)]">
              {contextSupportLabel(format.contextSupport)}
            </span>
          </span>
        </VpwSelectionCard>
      ))}
    </section>
  )
}
