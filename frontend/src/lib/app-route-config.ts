import type { WorkbenchPath } from "./workbench-navigation"

/** Paths from before the pages took their menu names; they redirect. */
export const legacyWorkbenchPaths: Readonly<Record<string, WorkbenchPath>> = {
  "/findings": "/triage",
  "/providers": "/data-sources",
  "/reports": "/evidence",
  "/waivers": "/risk-acceptance",
}

type RouteDetail = {
  eyebrow: string
  title: string
}

export const routeDetails: Record<WorkbenchPath, RouteDetail> = {
  "/": {
    eyebrow: "Operate",
    title: "Overview",
  },
  "/projects": {
    eyebrow: "Prepare",
    title: "Projects",
  },
  "/imports": {
    eyebrow: "Prepare",
    title: "Imports",
  },
  "/triage": {
    eyebrow: "Operate",
    title: "Triage",
  },
  "/risk-acceptance": {
    eyebrow: "Govern",
    title: "Risk Acceptance",
  },
  "/assets": {
    eyebrow: "Prepare",
    title: "Assets",
  },
  "/data-sources": {
    eyebrow: "System",
    title: "Data Sources",
  },
  "/evidence": {
    eyebrow: "Report",
    title: "Evidence Center",
  },
  "/policy": {
    eyebrow: "Govern",
    title: "Priority Policy",
  },
  "/settings": {
    eyebrow: "System",
    title: "Workspace Settings",
  },
}

export const unknownRouteDetail: RouteDetail = {
  eyebrow: "Workbench",
  title: "Workspace",
}

export const findingDetailRouteDetail: RouteDetail = {
  eyebrow: "Operate",
  title: "Finding detail",
}

const importsNewRouteDetail: RouteDetail = {
  eyebrow: "Prepare",
  title: "New import",
}

const importsFormatsRouteDetail: RouteDetail = {
  eyebrow: "Prepare",
  title: "Supported formats",
}

function importsRunRouteDetail(pathname: string): RouteDetail {
  const [, rawRunId = ""] = pathname.match(/^\/imports\/runs\/([^/]+)/) ?? []
  const runId = decodeRouteSegment(rawRunId)
  const shortRunId = runId ? runId.slice(0, 8) : "selected"
  return {
    eyebrow: "Prepare",
    title: `Import run ${shortRunId}`,
  }
}

const routePathOrder: readonly WorkbenchPath[] = [
  "/projects",
  "/imports",
  "/triage",
  "/risk-acceptance",
  "/policy",
  "/assets",
  "/data-sources",
  "/evidence",
  "/settings",
  "/",
]

export function workbenchPathFromPathname(
  pathname: string,
): WorkbenchPath | null {
  if (pathname === "/" || pathname === "") return "/"
  // A finding's detail page belongs to Triage.
  if (pathname.startsWith("/findings/")) return "/triage"
  const legacy = legacyWorkbenchPaths[pathname.replace(/\/+$/, "")]
  if (legacy) return legacy
  for (const routePath of routePathOrder) {
    if (
      routePath !== "/" &&
      (pathname === routePath || pathname.startsWith(`${routePath}/`))
    ) {
      return routePath
    }
  }
  return null
}

export function routeDetailFromPathname(
  pathname: string,
  routePath: WorkbenchPath | null,
): RouteDetail {
  if (routePath === "/triage" && /^\/findings\/[^/]+/.test(pathname)) {
    return findingDetailRouteDetail
  }
  if (routePath === "/imports") {
    if (pathname === "/imports/new") return importsNewRouteDetail
    if (pathname === "/imports/formats") return importsFormatsRouteDetail
    if (/^\/imports\/runs\/[^/]+/.test(pathname)) {
      return importsRunRouteDetail(pathname)
    }
  }
  if (routePath) return routeDetails[routePath]
  return unknownRouteDetail
}

function decodeRouteSegment(value: string) {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}
