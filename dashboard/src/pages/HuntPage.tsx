import { ThreatHunt } from '../components/hunt/ThreatHunt'

export function HuntPage() {
  return (
    <div>
      <div className="mb-4">
        <h1 className="text-base font-semibold">Threat Hunt</h1>
        <p className="text-[11px] text-muted">
          Natural language queries over the event stream. Powered by the SENTRA AI engine.
        </p>
      </div>
      <ThreatHunt />
    </div>
  )
}
