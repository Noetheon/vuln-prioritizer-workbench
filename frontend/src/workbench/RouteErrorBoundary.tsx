import { Component, type ErrorInfo, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { Callout } from "@/components/vpw"

type RouteErrorBoundaryProps = {
  children: ReactNode
  resetKey: string
}

type RouteErrorBoundaryState = {
  hasError: boolean
  loadFailed?: boolean
}

export class RouteErrorBoundary extends Component<
  RouteErrorBoundaryProps,
  RouteErrorBoundaryState
> {
  state: RouteErrorBoundaryState = { hasError: false }

  static getDerivedStateFromError(error: unknown): RouteErrorBoundaryState {
    return {
      hasError: true,
      loadFailed:
        error instanceof Error &&
        /dynamically imported module|module script|chunkloaderror|loading chunk|preload css/i.test(
          error.message,
        ),
    }
  }

  componentDidCatch(_error: Error, _errorInfo: ErrorInfo) {
    // React still requires this hook for class error boundaries.
  }

  componentDidUpdate(previousProps: RouteErrorBoundaryProps) {
    if (this.state.hasError && previousProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false })
    }
  }

  render() {
    if (this.state.hasError) {
      return (
        <Callout
          severity="critical"
          title={
            this.state.loadFailed
              ? "Page update required"
              : "Workbench route error"
          }
        >
          <span>
            {this.state.loadFailed
              ? "This page could not load its files. The workbench may have been updated."
              : "Workbench route failed to render."}{" "}
            Save any open drafts before reloading this tab.
          </span>
          <Button
            type="button"
            className="mt-2"
            onClick={() => window.location.reload()}
          >
            Reload workbench
          </Button>
        </Callout>
      )
    }
    return this.props.children
  }
}
