import type { FindingPublic } from "@/api-client"
import { Link } from "@/lib/router"
import { findingWhyNow } from "@/lib/finding-urgency-summary"
import type { FindingsUrlSearch } from "./findings-search-state"
import { findingActionLabel } from "./FindingsDataTableModel"

/** The row already lists the signals and status. Keep the expanded reason on
 * the link and in quick view without repeating it below each CVE. */
export function FindingCveLink({
  finding,
  search,
  mobile = false,
}: {
  finding: FindingPublic
  search: FindingsUrlSearch
  mobile?: boolean
}) {
  const reason = findingWhyNow(finding)
  return (
    <Link
      aria-description={reason}
      className={
        mobile ? "finding-cve-link findings-mobile-cve" : "finding-cve-link"
      }
      params={{ findingId: finding.id }}
      search={search}
      title={`Open finding ${findingActionLabel(finding)}\n${reason}`}
      to="/findings/$findingId"
    >
      {finding.cve_id}
    </Link>
  )
}
