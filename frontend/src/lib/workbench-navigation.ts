import {
  Database,
  FileArchive,
  FileCheck2,
  FileInput,
  FolderKanban,
  LayoutDashboard,
  ListChecks,
  type LucideIcon,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react"

export type WorkbenchPath =
  | "/"
  | "/projects"
  | "/imports"
  | "/assets"
  | "/triage"
  | "/risk-acceptance"
  | "/policy"
  | "/evidence"
  | "/data-sources"
  | "/settings"

export type NavigationEntry = {
  icon: LucideIcon
  label: string
  to: WorkbenchPath
}

export type NavigationGroup = {
  items: readonly NavigationEntry[]
  label: string
}

// Keep the remediation queue next to the project overview.
export const workbenchNavigationGroups: readonly NavigationGroup[] = [
  {
    label: "Workspace",
    items: [
      { label: "Overview", icon: LayoutDashboard, to: "/" },
      { label: "Triage", icon: ListChecks, to: "/triage" },
      { label: "Assets", icon: ShieldCheck, to: "/assets" },
      { label: "Imports", icon: FileInput, to: "/imports" },
      { label: "Projects", icon: FolderKanban, to: "/projects" },
    ],
  },
  {
    label: "Governance",
    items: [
      { label: "Risk Acceptance", icon: FileCheck2, to: "/risk-acceptance" },
      { label: "Priority Policy", icon: SlidersHorizontal, to: "/policy" },
      { label: "Evidence Center", icon: FileArchive, to: "/evidence" },
    ],
  },
  {
    label: "System",
    items: [
      { label: "Data Sources", icon: Database, to: "/data-sources" },
      { label: "Workspace Settings", icon: Settings, to: "/settings" },
    ],
  },
]

export const workbenchNavigation: readonly NavigationEntry[] =
  workbenchNavigationGroups.flatMap((group) => group.items)
