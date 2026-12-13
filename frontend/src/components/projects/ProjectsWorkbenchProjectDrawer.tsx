import { Check, Copy } from "lucide-react"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { DetailDrawer, VpwBadge, VpwKeyValueList } from "@/components/vpw"
import { ProjectPolicyCard } from "./ProjectPolicyCard"
import {
  ActiveProjectDeletePanel,
  ActiveProjectEditForm,
} from "./ProjectsWorkbenchActiveControls"
import {
  evidenceState,
  formatDateTime,
  latestRunStatus,
  openFindings,
  type ProjectsWorkbenchProps,
} from "./projects-workbench-model"

type ProjectDetailDrawerProps = Pick<
  ProjectsWorkbenchProps,
  | "deleteConfirmed"
  | "editProjectForm"
  | "editProjectId"
  | "onCancelEditProject"
  | "onDeleteConfirmedChange"
  | "onDeleteProject"
  | "onEditProjectDescriptionChange"
  | "onEditProjectNameChange"
  | "onSaveProject"
  | "onSelectProject"
  | "projectActionLoading"
  | "projectListLoading"
  | "projectSummaryById"
  | "projects"
  | "selectedProjectId"
>

export function ProjectDetailDrawer(props: ProjectDetailDrawerProps) {
  const [copied, setCopied] = useState(false)
  const editingProject =
    props.projects.find((project) => project.id === props.editProjectId) ?? null

  if (!editingProject) return null

  const project = editingProject
  const summary = props.projectSummaryById[project.id] ?? null
  const evidence = evidenceState(summary)
  const openCount = openFindings(summary)
  const isActive = project.id === props.selectedProjectId

  function copyProjectId() {
    void navigator.clipboard.writeText(project.id).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    })
  }

  return (
    <DetailDrawer
      className="project-settings-drawer w-[min(100vw,40rem)] sm:max-w-none"
      status={
        isActive ? (
          <VpwBadge tone="success">Active</VpwBadge>
        ) : (
          <Button
            disabled={props.projectListLoading}
            onClick={() => props.onSelectProject(project.id)}
            size="sm"
            type="button"
          >
            Activate
          </Button>
        )
      }
      onOpenChange={(open) => {
        if (!open) props.onCancelEditProject()
      }}
      open
      title={project.name}
    >
      <Tabs className="w-full min-w-0" defaultValue="overview">
        <TabsList aria-label="Project details" className="mb-4 w-full">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="config">Configuration</TabsTrigger>
        </TabsList>
        <TabsContent className="flex flex-col gap-6" value="overview">
          {project.description ? (
            <p className="text-sm leading-5 text-[var(--vpw-text-secondary)] [overflow-wrap:anywhere]">
              {project.description}
            </p>
          ) : null}
          <VpwKeyValueList
            columns={2}
            density="compact"
            items={[
              { label: "Open findings", value: openCount ?? "Unavailable" },
              {
                label: "Latest run",
                value: summary ? latestRunStatus(summary) : "Unavailable",
              },
              {
                label: "Project ID",
                value: (
                  <div className="flex min-w-0 items-center gap-2 font-mono text-xs">
                    <span className="min-w-0 [overflow-wrap:anywhere]">
                      {project.id}
                    </span>
                    <Button
                      aria-label="Copy project ID"
                      className="h-5 w-5 shrink-0 text-[var(--vpw-text-secondary)] hover:text-[var(--vpw-text-primary)]"
                      onClick={copyProjectId}
                      size="icon-xs"
                      type="button"
                      variant="ghost"
                    >
                      {copied ? (
                        <Check className="h-3.5 w-3.5 text-[var(--vpw-green)]" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </Button>
                  </div>
                ),
              },
              {
                label: "Evidence status",
                value: (
                  <VpwBadge tone={evidence.tone}>{evidence.label}</VpwBadge>
                ),
              },
              { label: "Created", value: formatDateTime(project.created_at) },
              ...(formatDateTime(project.created_at) ===
              formatDateTime(project.updated_at)
                ? []
                : [
                    {
                      label: "Updated",
                      value: formatDateTime(project.updated_at),
                    },
                  ]),
            ]}
          />
        </TabsContent>
        <TabsContent className="flex flex-col gap-6" value="config">
          <ProjectDrawerEditCard {...props} />
          <ProjectPolicyCard projectId={project.id} />
          <ProjectDrawerDangerCard {...props} selectedProject={project} />
        </TabsContent>
      </Tabs>
    </DetailDrawer>
  )
}

function ProjectDrawerEditCard(
  props: Pick<
    ProjectsWorkbenchProps,
    | "editProjectForm"
    | "onCancelEditProject"
    | "onEditProjectDescriptionChange"
    | "onEditProjectNameChange"
    | "onSaveProject"
    | "projectActionLoading"
  >,
) {
  return (
    <div className="flex flex-col gap-4 rounded-xl border border-[var(--vpw-border-default)] bg-[var(--vpw-bg-card)] p-5">
      <div className="flex flex-col gap-1">
        <h3 className="font-bold text-sm text-[var(--vpw-text-primary)]">
          Project details
        </h3>
      </div>
      <ActiveProjectEditForm {...props} />
    </div>
  )
}

function ProjectDrawerDangerCard(
  props: Pick<
    ProjectsWorkbenchProps,
    | "deleteConfirmed"
    | "onDeleteConfirmedChange"
    | "onDeleteProject"
    | "projectActionLoading"
  > & {
    selectedProject: NonNullable<ProjectsWorkbenchProps["selectedProject"]>
  },
) {
  return (
    <div className="project-drawer-danger-zone flex flex-col gap-4 rounded-xl border border-[var(--vpw-border-default)] p-5">
      <div className="flex flex-col gap-1">
        <h3 className="font-bold text-sm text-[var(--vpw-red)]">
          Delete project
        </h3>
        <p className="text-xs text-[var(--vpw-text-secondary)]">
          This permanently deletes the project and its findings.
        </p>
      </div>
      <ActiveProjectDeletePanel {...props} />
    </div>
  )
}
