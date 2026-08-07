import { PolicyConsole } from '../components/policy/PolicyConsole'

export function PoliciesPage() {
  return (
    <div>
      <div className="mb-4">
        <h1 className="text-base font-semibold">Policy Configuration</h1>
        <p className="text-[11px] text-muted">
          Edit security policies in YAML. Changes apply hot — no restart required.
        </p>
      </div>
      <PolicyConsole />
    </div>
  )
}
