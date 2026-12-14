import { ListFilter } from "lucide-react"
import { Button } from "@/components/ui/button"
import { useId, useState, type ReactNode } from "react"

import { cn } from "@/lib/utils"

import { VpwSearchControl } from "./VpwSearchControl"

export type VpwFilterBarProps = {
  actions?: ReactNode
  compactFilterCount?: number
  children?: ReactNode
  className?: string
  leading?: ReactNode
  searchClassName?: string
  searchLabel?: string
  searchPlaceholder?: string
  searchTitle?: string
  searchValue?: string
  onSearchChange?: (value: string) => void
}

export function VpwFilterBar({
  actions,
  compactFilterCount,
  children,
  className,
  leading,
  onSearchChange,
  searchClassName,
  searchLabel = "Search",
  searchPlaceholder = "Search findings, assets, services",
  searchTitle = "Search",
  searchValue,
}: VpwFilterBarProps) {
  const searchId = useId()
  const controlsId = useId()
  const [expanded, setExpanded] = useState(false)
  const collapsible = compactFilterCount !== undefined && Boolean(children)

  return (
    <section
      aria-label="Filters"
      data-expanded={collapsible ? expanded : undefined}
      className={cn("vpw-filter-bar", className)}
    >
      {leading ? (
        <div className="vpw-filter-bar__leading">{leading}</div>
      ) : null}
      <div
        className={cn(
          "vpw-filter-field vpw-filter-field--search",
          searchClassName,
        )}
      >
        <label className="vpw-label vpw-filter-label" htmlFor={searchId}>
          {searchTitle}
        </label>
        <VpwSearchControl
          aria-label={searchLabel}
          id={searchId}
          onChange={(event) => onSearchChange?.(event.target.value)}
          placeholder={searchPlaceholder}
          value={searchValue}
        />
      </div>
      {collapsible && (
        <Button
          className="vpw-filter-toggle"
          type="button"
          variant="outline"
          aria-expanded={expanded}
          aria-controls={controlsId}
          onClick={() => setExpanded(!expanded)}
        >
          <ListFilter aria-hidden="true" />
          Filters{compactFilterCount ? ` (${compactFilterCount})` : ""}
        </Button>
      )}
      {children ? (
        <div id={controlsId} className="vpw-filter-bar__controls">
          {children}
        </div>
      ) : null}
      {actions ? (
        <div className="vpw-filter-bar__actions">{actions}</div>
      ) : null}
    </section>
  )
}
