import { Fragment } from "react"

export function RunFileName({ name }: { name: string }) {
  // Prefer existing delimiters over splitting an extension. A soft break adds
  // no characters to the filename when an analyst selects and copies it.
  if (!name.includes("_")) return name
  return Array.from(name.matchAll(/[^_]+|_+/g), (part) => (
    <Fragment key={part.index}>
      {part[0]}
      {part[0].startsWith("_") ? <wbr /> : null}
    </Fragment>
  ))
}
