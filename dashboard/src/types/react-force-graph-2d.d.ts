declare module 'react-force-graph-2d' {
  import { Component } from 'react'

  interface GraphData {
    nodes: object[]
    links: object[]
  }

  interface ForceGraphProps {
    graphData?: GraphData
    backgroundColor?: string
    nodeCanvasObject?: (node: object, ctx: CanvasRenderingContext2D, globalScale: number) => void
    nodeCanvasObjectMode?: (node: object) => string
    linkCanvasObject?: (link: object, ctx: CanvasRenderingContext2D, globalScale: number) => void
    linkCanvasObjectMode?: (link: object) => string
    onNodeClick?: (node: object, event: MouseEvent) => void
    onBackgroundClick?: (event: MouseEvent) => void
    nodeLabel?: string | ((node: object) => string)
    cooldownTicks?: number
    linkDirectionalArrowLength?: number
    linkDirectionalArrowRelPos?: number
    linkDirectionalArrowColor?: (link: object) => string
    width?: number
    height?: number
    [key: string]: unknown
  }

  export default class ForceGraph2D extends Component<ForceGraphProps> {
    zoom(k: number): void
    zoomToFit(duration?: number): void
    centerAt(x?: number, y?: number, duration?: number): void
  }
}
