type RunSource = {
  filename?: string | null
  input_type: string
  uploads?: { input?: unknown } | null
}

export function runSourceFile(run: RunSource): string | null {
  const input = run.uploads?.input
  const upload =
    input && typeof input === "object" ? (input as Record<string, unknown>) : {}
  for (const candidate of [
    run.filename,
    upload.original_filename,
    upload.stored_filename,
    upload.filename,
  ]) {
    if (typeof candidate === "string" && candidate.trim()) return candidate
  }
  return null
}

export function nonFileRunLabel(type: string) {
  switch (type) {
    case "reevaluation":
      return "Re-evaluation"
    case "project_state":
      return "Project state"
    case "provider_update":
      return "Provider update"
    default:
      return null
  }
}

/** A run may have a source without having an uploaded file. */
export function runFileLabel(run: RunSource): string {
  return (
    runSourceFile(run) ??
    nonFileRunLabel(run.input_type) ??
    `${run.input_type} upload`
  )
}
