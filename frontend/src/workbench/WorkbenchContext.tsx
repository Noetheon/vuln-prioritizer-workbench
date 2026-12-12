import { useLocation, useNavigate } from "@/lib/router"
import { useQueryClient } from "@tanstack/react-query"
import {
  type Dispatch,
  type ReactNode,
  type SetStateAction,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react"
import type {
  ProjectPublic,
  ProviderStatusPublic,
  WorkbenchCapabilitiesPublic,
  WorkbenchStatus,
} from "../api-client"
import { apiErrorMessage } from "../lib/app-errors"
import { millisecondsUntilUtcDayChange } from "../lib/decision-freshness"
import {
  useWorkbenchCapabilitiesQuery,
  useWorkbenchProviderStatusQuery,
  useWorkbenchStatusQuery,
  workbenchProviderStatusQueryKey,
} from "./useWorkbenchRuntimeQueries"
import { runDetailNeedsPolling } from "./workbench-query-model"
import { useProjectsQuery, useRunDetailQuery } from "./useWorkbenchQueries"
import {
  normalizeSelectedProjectId,
  projectSwitchLocation,
  searchStringFromUrlSearch,
  selectedProjectIdFromSearch,
  selectedProjectUrlSearch,
} from "./selected-project-search"
import {
  invalidateProjectScopedWorkbenchQueries,
  invalidateWorkbenchProjectQueries,
  workbenchQueryKeys,
} from "./workbench-query-keys"

const SELECTED_PROJECT_STORAGE_KEY = "vpw.selectedProjectId"

type SelectedProjectIdUpdate = string | ((previousProjectId: string) => string)

function readStoredSelectedProjectId() {
  if (typeof window === "undefined") {
    return ""
  }
  try {
    return window.localStorage.getItem(SELECTED_PROJECT_STORAGE_KEY) ?? ""
  } catch {
    return ""
  }
}

function persistSelectedProjectId(projectId: string) {
  if (typeof window === "undefined") {
    return
  }
  try {
    if (projectId) {
      window.localStorage.setItem(SELECTED_PROJECT_STORAGE_KEY, projectId)
    } else {
      window.localStorage.removeItem(SELECTED_PROJECT_STORAGE_KEY)
    }
  } catch {
    // Storage can be blocked in private or embedded browser contexts.
  }
}

export type WorkbenchContextValue = {
  capabilities: WorkbenchCapabilitiesPublic | null
  capabilitiesError: string
  capabilitiesLoading: boolean
  projectListError: string
  projectListLoading: boolean
  projects: ProjectPublic[]
  providerStatus: ProviderStatusPublic | null
  providerStatusError: string
  providerStatusLoading: boolean
  trackImport: (runId: string, projectId: string) => void
  importInProgress: boolean
  refreshProjects: (preferredProjectId?: string) => Promise<void>
  refreshProviderStatus: () => Promise<void>
  selectedProject: ProjectPublic | null
  selectedProjectId: string
  setSelectedProjectId: Dispatch<SetStateAction<string>>
  status: WorkbenchStatus | null
  statusError: string
  // Changes project from the header: drops the page and any run, asset,
  // or finding of the previous project.
  switchProject: (projectId: string) => void
}

const WorkbenchContext = createContext<WorkbenchContextValue | null>(null)

function activeSearchString(fallbackSearch: string) {
  return typeof window === "undefined" ? fallbackSearch : window.location.search
}

function activePathname(fallbackPathname: string) {
  return typeof window === "undefined"
    ? fallbackPathname
    : window.location.pathname
}

// Keep the existing run query alive when navigation unmounts the import page.
function ImportCompletion({
  runId,
  onFinish,
}: {
  runId: string
  onFinish: (id: string) => void
}) {
  const { data, isError } = useRunDetailQuery(runId, true)
  useEffect(() => {
    if (isError || (data && !runDetailNeedsPolling(data))) onFinish(runId)
  }, [data, isError, onFinish, runId])
  return null
}

export function WorkbenchProvider({ children }: { children: ReactNode }) {
  const location = useLocation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>
    function schedule() {
      timer = setTimeout(() => {
        void queryClient.invalidateQueries({ queryKey: workbenchQueryKeys.all })
        schedule()
      }, millisecondsUntilUtcDayChange(new Date()))
    }
    schedule()
    return () => clearTimeout(timer)
  }, [queryClient])
  const capabilitiesQuery = useWorkbenchCapabilitiesQuery()
  const providerStatusQuery = useWorkbenchProviderStatusQuery()
  const statusQuery = useWorkbenchStatusQuery()
  const projectsQuery = useProjectsQuery()
  const projects = projectsQuery.data?.data ?? []
  const urlSelectedProjectId = selectedProjectIdFromSearch(location.searchStr)
  const [selectedProjectIdState, setSelectedProjectIdState] = useState(
    () => urlSelectedProjectId || readStoredSelectedProjectId(),
  )
  const projectIds = useMemo(
    () => projects.map((project) => project.id),
    [projects],
  )
  const selectedProjectId = useMemo(
    () =>
      projectsQuery.isSuccess
        ? normalizeSelectedProjectId(
            [urlSelectedProjectId, selectedProjectIdState],
            projectIds,
          )
        : "",
    [
      projectIds,
      projectsQuery.isSuccess,
      selectedProjectIdState,
      urlSelectedProjectId,
    ],
  )

  const selectProjectId = useCallback(
    (nextProjectId: string, { replace }: { replace: boolean }) => {
      persistSelectedProjectId(nextProjectId)
      setSelectedProjectIdState(nextProjectId)
      const currentLocationSearch = activeSearchString(location.searchStr)
      const nextSearch = selectedProjectUrlSearch(
        currentLocationSearch,
        nextProjectId,
      )
      const currentSearch = currentLocationSearch.startsWith("?")
        ? currentLocationSearch.slice(1)
        : currentLocationSearch
      if (searchStringFromUrlSearch(nextSearch) === currentSearch) {
        return
      }
      void navigate({
        replace,
        search: () => nextSearch,
      })
    },
    [location.searchStr, navigate],
  )

  const setSelectedProjectId = useCallback(
    (update: SetStateAction<string>) => {
      const nextProjectId =
        typeof update === "function" ? update(selectedProjectId) : update
      selectProjectId(nextProjectId, { replace: false })
    },
    [selectProjectId, selectedProjectId],
  )

  useEffect(() => {
    if (!projectsQuery.isSuccess) {
      return
    }
    if (
      selectedProjectId === selectedProjectIdState &&
      selectedProjectId === urlSelectedProjectId
    ) {
      return
    }
    selectProjectId(selectedProjectId, { replace: true })
  }, [
    projectsQuery.isSuccess,
    selectProjectId,
    selectedProjectId,
    selectedProjectIdState,
    urlSelectedProjectId,
  ])

  const switchProject = useCallback(
    (nextProjectId: string) => {
      persistSelectedProjectId(nextProjectId)
      setSelectedProjectIdState(nextProjectId)
      void navigate(
        projectSwitchLocation(
          activePathname(location.pathname),
          activeSearchString(location.searchStr),
          nextProjectId,
        ),
      )
    },
    [location.pathname, location.searchStr, navigate],
  )

  const refreshProjects = useCallback(
    async (preferredProjectId?: string) => {
      await invalidateWorkbenchProjectQueries(queryClient)
      if (preferredProjectId) {
        setSelectedProjectId(preferredProjectId)
      }
    },
    [queryClient, setSelectedProjectId],
  )

  const refreshProviderStatus = useCallback(async () => {
    await queryClient.invalidateQueries({
      queryKey: workbenchProviderStatusQueryKey,
    })
  }, [queryClient])

  const [pendingImports, setPendingImports] = useState<Record<string, string>>(
    {},
  )
  const trackImport = useCallback((runId: string, projectId: string) => {
    setPendingImports((current) => ({ ...current, [runId]: projectId }))
  }, [])
  const finishImport = useCallback(
    (runId: string) => {
      const projectId = pendingImports[runId]
      if (!projectId) return
      // The detail page already refreshes its project on terminal status.
      if (location.pathname !== "/imports/runs/" + runId) {
        void invalidateProjectScopedWorkbenchQueries(queryClient, projectId)
        void queryClient.invalidateQueries({
          queryKey: workbenchQueryKeys.projects(),
        })
      }
      setPendingImports((current) => {
        const remaining = { ...current }
        delete remaining[runId]
        return remaining
      })
    },
    [location.pathname, pendingImports, queryClient],
  )
  const importInProgress =
    Object.values(pendingImports).includes(selectedProjectId)

  const value = useMemo<WorkbenchContextValue>(
    () => ({
      capabilities: capabilitiesQuery.data ?? null,
      capabilitiesError: capabilitiesQuery.isError
        ? apiErrorMessage(
            "Workbench capabilities unavailable",
            capabilitiesQuery.error,
          )
        : "",
      capabilitiesLoading:
        capabilitiesQuery.isLoading || capabilitiesQuery.isFetching,
      projectListError: projectsQuery.isError
        ? apiErrorMessage("Projects unavailable", projectsQuery.error)
        : "",
      projectListLoading: projectsQuery.isLoading || projectsQuery.isFetching,
      projects,
      providerStatus: providerStatusQuery.data ?? null,
      providerStatusError: providerStatusQuery.isError
        ? apiErrorMessage(
            "Provider status unavailable",
            providerStatusQuery.error,
          )
        : "",
      providerStatusLoading:
        providerStatusQuery.isLoading || providerStatusQuery.isFetching,
      trackImport,
      importInProgress,
      refreshProjects,
      refreshProviderStatus,
      selectedProject:
        projects.find((project) => project.id === selectedProjectId) ?? null,
      selectedProjectId,
      setSelectedProjectId,
      status: statusQuery.data ?? null,
      statusError: statusQuery.isError ? "Data services unavailable" : "",
      switchProject,
    }),
    [
      capabilitiesQuery.data,
      capabilitiesQuery.error,
      capabilitiesQuery.isError,
      capabilitiesQuery.isFetching,
      capabilitiesQuery.isLoading,
      projects,
      providerStatusQuery.data,
      providerStatusQuery.error,
      providerStatusQuery.isError,
      providerStatusQuery.isFetching,
      providerStatusQuery.isLoading,
      projectsQuery.error,
      projectsQuery.isFetching,
      projectsQuery.isError,
      projectsQuery.isLoading,
      trackImport,
      importInProgress,
      refreshProjects,
      refreshProviderStatus,
      selectedProjectId,
      setSelectedProjectId,
      statusQuery.data,
      statusQuery.isError,
      switchProject,
    ],
  )

  return (
    <WorkbenchContext.Provider value={value}>
      {Object.keys(pendingImports).map((id) => (
        <ImportCompletion key={id} runId={id} onFinish={finishImport} />
      ))}
      {children}
    </WorkbenchContext.Provider>
  )
}

export function useWorkbenchContext() {
  const value = useContext(WorkbenchContext)
  if (value === null) {
    throw new Error("useWorkbenchContext must be used within WorkbenchProvider")
  }
  return value
}

export type { SelectedProjectIdUpdate }
