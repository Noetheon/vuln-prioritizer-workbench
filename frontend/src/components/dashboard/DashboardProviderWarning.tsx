import { VpwStatusBanner } from "@/components/vpw"
import { Link } from "@/lib/router"

export function DashboardProviderWarning({ detail }: { detail: string }) {
  return (
    <VpwStatusBanner
      inline
      title="Provider data needs refresh"
      tone="warning"
      action={
        <Link
          className="font-medium underline underline-offset-4"
          to="/data-sources"
        >
          Open Data Sources
        </Link>
      }
    >
      {detail}
    </VpwStatusBanner>
  )
}
