import { useEffect, useState } from "react"

const storageKey = "vpw-summary-density"
type Density = "full" | "compact"

function readDensity(): Density {
  try {
    return window.localStorage.getItem(storageKey) === "compact"
      ? "compact"
      : "full"
  } catch {
    return "full"
  }
}

/** A display preference for this browser, independent of project and URL. */
export function useSummaryDensity() {
  const [density, setDensity] = useState(readDensity)

  useEffect(() => {
    function sync(event: StorageEvent) {
      if (event.key === storageKey || event.key === null)
        setDensity(readDensity())
    }
    window.addEventListener("storage", sync)
    return () => window.removeEventListener("storage", sync)
  }, [])

  function selectDensity(value: string) {
    if (value !== "full" && value !== "compact") return
    setDensity(value)
    try {
      window.localStorage.setItem(storageKey, value)
    } catch {
      // The shell retains the selection while storage is blocked.
    }
  }

  return { density, selectDensity }
}
