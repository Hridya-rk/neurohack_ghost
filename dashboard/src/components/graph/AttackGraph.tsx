import { useRef, useCallback, useState } from 'react'
import ForceGraph2D from 'react-force-graph-2d'
import type { GraphSnapshot, GraphNode, GraphLink } from '../../lib/types'
import { NODE_COLORS, riskColor } from '../../lib/utils'
import { ZoomIn, ZoomOut, Maximize, RefreshCw } from 'lucide-react'

interface Props {
  data: GraphSnapshot
}

interface FGNode {
  id: string
  type: string
  label: string
  risk: number
  x?: number
  y?: number
  vx?: number
  vy?: number
}

interface FGLink {
  source: string | FGNode
  target: string | FGNode
  type: string
  weight: number
}

export function AttackGraph({ data }: Props) {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const graphRef = useRef<any>(null)
  const [highlightNodes, setHighlightNodes] = useState<Set<string>>(new Set())
  const [highlightLinks, setHighlightLinks] = useState<Set<FGLink>>(new Set())
  const [selectedNode, setSelectedNode] = useState<FGNode | null>(null)

  const graphData = {
    nodes: data.nodes.map(n => ({ ...n })),
    links: data.links.map(l => ({ ...l })),
  }

  const handleNodeClick = useCallback((node: FGNode) => {
    setSelectedNode(node)
    // Highlight connected nodes/links
    const connectedNodeIds = new Set<string>([node.id])
    const connectedLinks = new Set<FGLink>()

    for (const link of graphData.links) {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const srcId = typeof link.source === 'object' ? (link.source as any).id : link.source
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const tgtId = typeof link.target === 'object' ? (link.target as any).id : link.target
      if (srcId === node.id || tgtId === node.id) {
        connectedNodeIds.add(srcId)
        connectedNodeIds.add(tgtId)
        connectedLinks.add(link as FGLink)
      }
    }
    setHighlightNodes(connectedNodeIds)
    setHighlightLinks(connectedLinks)
  }, [graphData.links])

  const paintNode = useCallback((node: FGNode, ctx: CanvasRenderingContext2D) => {
    const isHighlighted = highlightNodes.size === 0 || highlightNodes.has(node.id)
    const baseColor = NODE_COLORS[node.type] ?? '#7D8A9A'
    const hasRisk = node.risk > 0.6

    const x = node.x ?? 0
    const y = node.y ?? 0
    const radius = node.type === 'user' ? 7 : node.type === 'endpoint' ? 5 : 6

    // Risk halo
    if (hasRisk && isHighlighted) {
      ctx.beginPath()
      ctx.arc(x, y, radius + 4, 0, 2 * Math.PI)
      ctx.fillStyle = `${riskColor(node.risk)}22`
      ctx.fill()
      ctx.strokeStyle = `${riskColor(node.risk)}66`
      ctx.lineWidth = 1
      ctx.stroke()
    }

    // Node circle
    ctx.beginPath()
    ctx.arc(x, y, radius, 0, 2 * Math.PI)
    ctx.fillStyle = isHighlighted ? baseColor : `${baseColor}40`
    ctx.fill()

    if (node.risk > 0.7) {
      ctx.strokeStyle = riskColor(node.risk)
      ctx.lineWidth = 2
      ctx.stroke()
    }

    // Label
    if (isHighlighted) {
      ctx.font = '9px JetBrains Mono, monospace'
      ctx.fillStyle = isHighlighted ? '#E6EDF3' : '#7D8A9A'
      ctx.textAlign = 'center'
      ctx.fillText(node.label.length > 18 ? node.label.slice(0, 16) + '…' : node.label, x, y + radius + 10)
    }
  }, [highlightNodes])

  const paintLink = useCallback((link: FGLink, ctx: CanvasRenderingContext2D) => {
    const isHighlighted = highlightLinks.size === 0 || highlightLinks.has(link)
    ctx.strokeStyle = isHighlighted ? 'rgba(57,197,207,0.5)' : 'rgba(30,39,51,0.8)'
    ctx.lineWidth = isHighlighted ? 1.5 : 0.5
  }, [highlightLinks])

  return (
    <div className="card overflow-hidden relative" style={{ height: 'calc(100vh - 160px)', minHeight: 400 }}>
      {/* Controls */}
      <div className="absolute top-3 right-3 z-10 flex flex-col gap-1">
        <button
          id="graph-zoom-in"
          onClick={() => graphRef.current?.zoom(1.5)}
          className="w-7 h-7 bg-surface border border-border rounded flex items-center justify-center text-muted hover:text-text transition-colors"
        >
          <ZoomIn size={12} />
        </button>
        <button
          id="graph-zoom-out"
          onClick={() => graphRef.current?.zoom(0.7)}
          className="w-7 h-7 bg-surface border border-border rounded flex items-center justify-center text-muted hover:text-text transition-colors"
        >
          <ZoomOut size={12} />
        </button>
        <button
          id="graph-fit"
          onClick={() => graphRef.current?.zoomToFit(400)}
          className="w-7 h-7 bg-surface border border-border rounded flex items-center justify-center text-muted hover:text-text transition-colors"
        >
          <Maximize size={12} />
        </button>
        <button
          id="graph-reset"
          onClick={() => setHighlightNodes(new Set())}
          className="w-7 h-7 bg-surface border border-border rounded flex items-center justify-center text-muted hover:text-text transition-colors"
        >
          <RefreshCw size={12} />
        </button>
      </div>

      {/* Legend */}
      <div className="absolute top-3 left-3 z-10 card p-2 space-y-1">
        <div className="text-[9px] text-muted uppercase tracking-wider mb-1">Node Types</div>
        {Object.entries(NODE_COLORS).map(([type, color]) => (
          <div key={type} className="flex items-center gap-1.5">
            <div className="w-2 h-2 rounded-full" style={{ background: color }} />
            <span className="text-[9px] text-muted capitalize">{type}</span>
          </div>
        ))}
        <div className="border-t border-border mt-1 pt-1">
          <div className="flex items-center gap-1.5">
            <div className="w-2 h-2 rounded-full bg-accent-red" style={{ boxShadow: '0 0 4px rgba(248,81,73,0.6)' }} />
            <span className="text-[9px] text-muted">High risk</span>
          </div>
        </div>
      </div>

      {/* Selected node info */}
      {selectedNode && (
        <div className="absolute bottom-3 left-3 z-10 card p-2 w-48">
          <div className="text-[9px] text-muted uppercase tracking-wider mb-1">Selected</div>
          <div className="num text-xs font-semibold text-text">{selectedNode.label}</div>
          <div className="flex items-center gap-2 mt-1">
            <span className="text-[9px] text-muted capitalize">{selectedNode.type}</span>
            <span
              className="num text-[9px] font-bold"
              style={{ color: riskColor(selectedNode.risk) }}
            >
              {(selectedNode.risk * 100).toFixed(0)}% risk
            </span>
          </div>
        </div>
      )}

      <ForceGraph2D
        ref={graphRef}
        graphData={graphData as { nodes: FGNode[]; links: FGLink[] }}
        backgroundColor="#0B0F14"
        nodeCanvasObject={paintNode as (node: object, ctx: CanvasRenderingContext2D) => void}
        nodeCanvasObjectMode={() => 'replace'}
        linkCanvasObject={paintLink as (link: object, ctx: CanvasRenderingContext2D) => void}
        linkCanvasObjectMode={() => 'replace'}
        onNodeClick={handleNodeClick as (node: object) => void}
        onBackgroundClick={() => {
          setHighlightNodes(new Set())
          setHighlightLinks(new Set())
          setSelectedNode(null)
        }}
        nodeLabel={(node: object) => (node as FGNode).label}
        cooldownTicks={100}
        linkDirectionalArrowLength={4}
        linkDirectionalArrowRelPos={0.9}
        linkDirectionalArrowColor={() => 'rgba(57,197,207,0.4)'}
      />
    </div>
  )
}
