import { FileCheck2, UploadCloud } from "lucide-react"
import {
  useState,
  type ChangeEvent,
  type DragEvent,
  type ReactNode,
} from "react"

import { cn } from "@/lib/utils"
import { Button } from "../ui/button"

export type VpwFileInputProps = {
  id: string
  label: string
  accept?: string
  acceptedLabel?: string
  "aria-describedby"?: string
  "aria-errormessage"?: string
  "aria-invalid"?: boolean | "true" | "false"
  "aria-required"?: boolean | "true" | "false"
  className?: string
  disabled?: boolean
  emptyIcon?: ReactNode
  file?: File | null
  fileIcon?: ReactNode
  layout?: "default" | "centered"
  name?: string
  onFileChange: (file: File | null) => void
  selectedDescription?: string
  selectedTone?: "default" | "accepted"
  showAcceptedText?: boolean
  showSelectedFileActions?: boolean
}

export function VpwFileInput({
  accept,
  acceptedLabel,
  "aria-describedby": ariaDescribedBy,
  "aria-errormessage": ariaErrorMessage,
  "aria-invalid": ariaInvalid,
  "aria-required": ariaRequired,
  className,
  disabled = false,
  emptyIcon,
  file,
  fileIcon,
  id,
  label,
  layout = "default",
  name,
  onFileChange,
  selectedDescription,
  selectedTone = "default",
  showAcceptedText = true,
  showSelectedFileActions = false,
}: VpwFileInputProps) {
  const acceptedText = acceptedLabel
    ? acceptedLabel
    : accept
      ? accept
          .split(",")
          .map((value) => value.trim())
          .filter(Boolean)
          .join(", ")
      : ""

  const [dragging, setDragging] = useState(false)
  const [dropError, setDropError] = useState(false)
  const help =
    (file && selectedDescription) ||
    (showAcceptedText && acceptedText ? `Accepted: ${acceptedText}` : null)

  function handleDragOver(event: DragEvent<HTMLLabelElement>) {
    if (!event.dataTransfer.types.includes("Files")) return
    event.preventDefault()
    event.dataTransfer.dropEffect = disabled ? "none" : "copy"
    if (!disabled) setDragging(true)
  }

  function handleDrop(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault()
    setDragging(false)
    if (disabled) return
    const files = event.dataTransfer.files
    if (files.length !== 1) {
      setDropError(true)
      return
    }
    setDropError(false)
    onFileChange(files[0])
  }

  function handleChange(event: ChangeEvent<HTMLInputElement>) {
    setDropError(false)
    onFileChange(event.target.files?.[0] ?? null)
    event.target.value = ""
  }

  return (
    <div className={cn("grid gap-2", className)}>
      <input
        accept={accept}
        aria-describedby={ariaDescribedBy}
        aria-errormessage={ariaErrorMessage}
        aria-label={label}
        aria-invalid={ariaInvalid}
        className="peer sr-only"
        disabled={disabled}
        id={id}
        name={name}
        onChange={handleChange}
        required={ariaRequired === true || ariaRequired === "true"}
        type="file"
      />
      <label
        className={cn(
          "flex cursor-pointer rounded-[var(--vpw-radius-lg)] border border-dashed border-[var(--vpw-border-strong)] bg-[var(--vpw-bg-card)] px-4 py-3 text-sm transition-colors",
          file && selectedTone === "accepted" && layout === "default"
            ? "min-h-20"
            : "min-h-28",
          layout === "centered"
            ? "flex-col items-center justify-center gap-3 text-center"
            : "items-center gap-3",
          "hover:border-[var(--vpw-blue)] hover:bg-[var(--vpw-bg-info)]",
          "peer-focus-visible:outline peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-[var(--vpw-focus-ring)]",
          dragging && "border-[var(--vpw-blue)] bg-[var(--vpw-bg-info)]",
          file &&
            selectedTone === "accepted" &&
            "border-[color-mix(in_srgb,var(--vpw-green)_34%,var(--vpw-border-default))] bg-[var(--vpw-bg-success)]",
          disabled &&
            "cursor-not-allowed border-[var(--vpw-border-disabled)] bg-[var(--vpw-bg-disabled)] text-[var(--vpw-text-disabled)]",
        )}
        htmlFor={id}
        onDragOver={handleDragOver}
        onDragLeave={(event) => {
          if (
            !(event.relatedTarget instanceof Node) ||
            !event.currentTarget.contains(event.relatedTarget)
          )
            setDragging(false)
        }}
        onDrop={handleDrop}
      >
        <span
          className={cn(
            "grid size-10 shrink-0 place-items-center rounded-[var(--vpw-radius-md)] bg-[var(--vpw-bg-panel)] text-[var(--vpw-blue)]",
            file &&
              selectedTone === "accepted" &&
              "bg-[var(--vpw-green)] text-[var(--vpw-bg-card)]",
          )}
        >
          {file
            ? (fileIcon ?? <FileCheck2 aria-hidden="true" className="size-5" />)
            : (emptyIcon ?? (
                <UploadCloud aria-hidden="true" className="size-5" />
              ))}
        </span>
        <span className="min-w-0">
          <span className="block font-semibold text-[var(--vpw-text-primary)] [overflow-wrap:anywhere]">
            {file ? file.name : "Choose or drop a file"}
          </span>
          {help ? (
            <span className="mt-1 block text-xs leading-5 text-[var(--vpw-text-muted)]">
              {help}
            </span>
          ) : null}
        </span>
      </label>
      {dropError ? (
        <p role="alert" className="text-sm text-[var(--vpw-red)]">
          Drop one file at a time.
        </p>
      ) : null}
      {file && showSelectedFileActions ? (
        <div className="flex flex-wrap gap-2">
          <Button asChild size="sm" variant="outline">
            <label className="cursor-pointer" htmlFor={id}>
              Change file
            </label>
          </Button>
          <Button
            onClick={() => {
              setDropError(false)
              onFileChange(null)
            }}
            size="sm"
            type="button"
            variant="outline"
          >
            Remove
          </Button>
        </div>
      ) : null}
    </div>
  )
}
