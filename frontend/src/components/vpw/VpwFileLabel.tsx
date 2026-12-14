import { Fragment } from "react"

export function VpwFileLabel({ text }: { text: string }) {
  // Prefer existing delimiters over splitting an extension. A soft break adds
  // no characters to the filename when an analyst selects and copies it.
  if (!text.includes("_")) return text
  return Array.from(text.matchAll(/[^_]+|_+/g), (part) => (
    <Fragment key={part.index}>
      {part[0]}
      {part[0].startsWith("_") ? <wbr /> : null}
    </Fragment>
  ))
}
