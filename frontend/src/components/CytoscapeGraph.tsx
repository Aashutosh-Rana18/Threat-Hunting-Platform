import { useEffect, useRef } from 'react';
import cytoscape, { type Core } from 'cytoscape';

interface GraphNode { id: string; type: string; label: string; risk_score: number }
interface GraphEdge { id: string; source: string; target: string; relationship: string }

const TYPE_COLORS: Record<string, string> = {
  USER: '#2dd9c4',
  HOST: '#5b8def',
  PROCESS: '#e6b94d',
  IP: '#e68a3d',
  DOMAIN: '#c084fc',
  FILE: '#7c8798',
};

const RELATIONSHIP_COLORS: Record<string, string> = {
  LOGGED_INTO: '#2dd9c4',
  EXECUTED: '#e6b94d',
  CONNECTED_TO: '#e68a3d',
  RESOLVED_TO: '#c084fc',
  CREATED: '#7c8798',
};

function riskColor(risk: number): string {
  if (risk >= 70) return '#ff3b5c';
  if (risk >= 40) return '#e68a3d';
  return '#232b38';
}

export function CytoscapeGraph({
  nodes, edges, onNodeClick,
}: { nodes: GraphNode[]; edges: GraphEdge[]; onNodeClick?: (id: string) => void }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const tooltipRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!containerRef.current) return;

    const cy = cytoscape({
      container: containerRef.current,
      elements: [
        ...nodes.map((n) => ({
          data: { id: n.id, label: n.label.length > 16 ? `${n.label.slice(0, 14)}…` : n.label, fullLabel: n.label, type: n.type, risk: n.risk_score },
        })),
        ...edges.map((e) => ({
          data: { id: e.id, source: e.source, target: e.target, relationship: e.relationship },
        })),
      ],
      style: [
        {
          selector: 'node',
          style: {
            'background-color': (ele: any) => TYPE_COLORS[ele.data('type')] || '#7c8798',
            'border-width': 2,
            'border-color': (ele: any) => riskColor(ele.data('risk')),
            label: 'data(label)',
            color: '#e4e9f1',
            'font-size': '8px',
            'font-family': 'IBM Plex Mono, monospace',
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'text-background-color': '#090c10',
            'text-background-opacity': 0.75,
            'text-background-padding': '2px',
            width: (ele: any) => `${16 + Math.min(ele.data('risk') || 0, 60) * 0.35}px`,
            height: (ele: any) => `${16 + Math.min(ele.data('risk') || 0, 60) * 0.35}px`,
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.2,
            'line-color': (ele: any) => RELATIONSHIP_COLORS[ele.data('relationship')] || '#232b38',
            'target-arrow-color': (ele: any) => RELATIONSHIP_COLORS[ele.data('relationship')] || '#232b38',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 0.6,
            'curve-style': 'bezier',
            opacity: 0.55,
          },
        },
      ],
      layout: {
        name: 'cose',
        animate: false,
        padding: 60,
        nodeRepulsion: () => 12000,
        idealEdgeLength: () => 140,
        edgeElasticity: () => 80,
        gravity: 25,
        numIter: 3000,
        nodeOverlap: 20,
      } as any,
      wheelSensitivity: 0.3,
      minZoom: 0.2,
      maxZoom: 3,
    });

    if (onNodeClick) {
      cy.on('tap', 'node', (evt) => onNodeClick(evt.target.id()));
    }
    // Full (untruncated) label on hover via a small positioned tooltip div,
    // since node labels are truncated to 14 chars + '…' above.
    const tooltip = tooltipRef.current;
    cy.on('mouseover', 'node', (evt) => {
      if (!tooltip) return;
      const pos = evt.target.renderedPosition();
      tooltip.textContent = evt.target.data('fullLabel');
      tooltip.style.left = `${pos.x}px`;
      tooltip.style.top = `${pos.y}px`;
      tooltip.style.display = 'block';
    });
    cy.on('mouseout', 'node', () => {
      if (!tooltip) return;
      tooltip.style.display = 'none';
    });
    cy.on('pan zoom', () => {
      if (tooltip) tooltip.style.display = 'none';
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
    };
  }, [nodes, edges, onNodeClick]);

  return (
    <div className="relative h-full w-full">
      <div ref={containerRef} className="h-full w-full" />
      <div
        ref={tooltipRef}
        style={{
          display: 'none',
          position: 'absolute',
          transform: 'translate(-50%, -140%)',
          pointerEvents: 'none',
          background: '#090c10',
          color: '#e4e9f1',
          border: '1px solid #232b38',
          borderRadius: '4px',
          padding: '2px 6px',
          fontSize: '11px',
          fontFamily: 'IBM Plex Mono, monospace',
          whiteSpace: 'nowrap',
          zIndex: 10,
        }}
      />
    </div>
  );
}