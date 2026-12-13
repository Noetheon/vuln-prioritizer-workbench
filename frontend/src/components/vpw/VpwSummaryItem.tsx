import { Button } from "@/components/ui/button"

type SummaryItemProps = {
  label: string
  value: string | number
  tone?: "warning" | "critical"
  onClick?: () => void
  disabled?: boolean
  pressed?: boolean
  ariaLabel?: string
  title?: string
}

export function VpwSummaryItem({
  label,
  value,
  tone,
  onClick,
  disabled,
  pressed,
  ariaLabel,
  title,
}: SummaryItemProps) {
  const content = (
    <>
      <span>{label}</span> <strong>{value}</strong>
    </>
  )
  const props = { className: "vpw-summary-item", "data-tone": tone, title }
  if (!onClick) return <span {...props}>{content}</span>
  return (
    <Button
      {...props}
      type="button"
      size="sm"
      variant="ghost"
      aria-pressed={pressed}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={onClick}
    >
      {content}
    </Button>
  )
}
