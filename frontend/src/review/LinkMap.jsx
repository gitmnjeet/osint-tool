import { useState, useRef, useLayoutEffect } from "react";
import {
  AtSign,
  Building2,
  FileText,
  Globe,
  Link2,
  Mail,
  Phone,
  Server,
  Fingerprint,
  UserRound,
  Package,
  Minus,
  Plus,
  Maximize,
  Landmark,
  Database,
  Route,
} from "lucide-react";

const tones = { verified: "#51dcc0", matching: "#b6a3ff", lead: "#f8be6c" };
const iconFor = (k) =>
  ({
    Phone,
    Username: AtSign,
    APK: Package,
    Email: Mail,
    URL: Link2,
    IP: Server,
    Domain: Globe,
    Organisation: Building2,
    Registry: Landmark,
    "Person mentioned": UserRound,
    "APK package": Package,
    "SHA-256": Fingerprint,
    "Test file": FileText,
    "Website host": Globe,
    "File hash": Fingerprint,
    "DNS record": Route,
  })[k] || (/profile/i.test(k) ? AtSign : Database);
export const EntityIcon = ({ kind, ...props }) => {
  const I = iconFor(kind);
  return <I {...props} />;
};
const positions = [
  [110, 216],
  [276, 62],
  [276, 373],
  [85, 62],
  [85, 373],
];
function layout(focus, links, compact) {
  const nodes = [
    { node: focus.a, x: 282, y: 216, main: true },
    { node: focus.b, x: 618, y: 216, main: true },
  ];
  if (compact) {
    Object.assign(nodes[0], { x: 186, y: 68 });
    Object.assign(nodes[1], { x: 186, y: 274 });
  }
  const edges = [{ link: focus, start: nodes[0], end: nodes[1], main: true }];
  if (compact) return { nodes, edges };
  const seen = new Set([focus.a.id, focus.b.id]);
  for (const side of [0, 1]) {
    const base = nodes[side];
    let count = 0;
    for (const link of links) {
      const node = link.a.id === base.node.id ? link.b : link.b.id === base.node.id ? link.a : null;
      if (!node || seen.has(node.id) || count >= positions.length) continue;
      const [left, y] = positions[count++],
        target = { node, x: side ? 900 - left : left, y, link };
      nodes.push(target);
      edges.push({ start: base, end: target, link });
      seen.add(node.id);
    }
  }
  return { nodes, edges };
}
function action(handler) {
  return {
    role: "button",
    tabIndex: 0,
    onClick: handler,
    onKeyDown: (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        handler();
      }
    },
  };
}
export function LinkMap({ focus, links, select, inspect }) {
  const [zoom, setZoom] = useState(1);
  const holder = useRef(null);
  const [compact, setCompact] = useState(false);
  useLayoutEffect(() => {
    const resize = () => setCompact(holder.current.clientWidth < 670);
    const observer = new ResizeObserver(resize);
    observer.observe(holder.current);
    resize();
    return () => observer.disconnect();
  }, []);
  useLayoutEffect(() => {
    const box = holder.current;
    box.scrollLeft = (box.scrollWidth - box.clientWidth) / 2;
    box.scrollTop = (box.scrollHeight - box.clientHeight) / 2;
  }, [zoom, compact, focus.id]);
  const { nodes, edges } = layout(focus, links, compact);
  return (
    <div className="review-map">
      <div className="map-hint">
        Local view &nbsp; / &nbsp; {edges.length} of {links.length} links
      </div>
      <div className="map-controls">
        <button title="Zoom out" disabled={zoom <= 1} onClick={() => setZoom(zoom - 0.25)}>
          <Minus />
        </button>
        <button title="Fit map" onClick={() => setZoom(1)}>
          <Maximize />
        </button>
        <button title="Zoom in" disabled={zoom >= 2} onClick={() => setZoom(zoom + 0.25)}>
          <Plus />
        </button>
      </div>
      <div className="canvas-scroll" ref={holder}>
        <svg
          viewBox={compact ? "0 0 372 388" : "0 0 900 452"}
          style={{ width: 100 * zoom + "%" }}
          className="map-svg"
          aria-label="Relationship map. Select a link to focus it, or use the findings list."
        >
          {edges.map(({ start: a, end: b, link: l, main }) => {
            const color = tones[l.level],
              x = (a.x + b.x) / 2,
              y = (a.y + b.y) / 2 + (b.y > a.y && Math.abs(a.x - b.x) < 12 ? 34 : 0);
            const label = main
              ? l.id +
                "   /   " +
                (l.level === "matching" ? "Match" : l.level === "lead" ? "Lead" : "Verified")
              : l.id;
            const w = main ? Math.max(154, label.length * 9 + 16) : Math.max(46, 10 * l.id.length + 16);
            return (
              <g
                key={l.id}
                {...action(() => (main ? inspect(l) : select(l)))}
                aria-label={l.id + " " + l.title}
                className="map-hit"
              >
                <title>{l.title}</title>
                <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="transparent" strokeWidth="22" />
                <line
                  x1={a.x}
                  y1={a.y}
                  x2={b.x}
                  y2={b.y}
                  stroke={color}
                  strokeOpacity={main ? 1 : 0.7}
                  strokeWidth={main ? 3 : 1.7}
                  strokeDasharray={
                    l.level === "verified" ? undefined : l.level === "matching" ? "8 5" : "3 5"
                  }
                />
                <rect
                  x={x - w / 2}
                  y={y - 14}
                  rx={8}
                  width={w}
                  height={28}
                  fill={main ? "#2a2446" : "#151a29"}
                  stroke={color}
                  strokeOpacity={main ? 1 : 0.55}
                />
                <text x={x} y={y + 5} fill={color} fontSize="14" fontWeight="650" textAnchor="middle">
                  {label}
                </text>
              </g>
            );
          })}
          {nodes.map(({ node: n, x, y, main, link }, i) => {
            const Icon = iconFor(n.kind),
              color = main ? tones[focus.level] : "#bbcae4",
              r = main ? 32 : 24;
            const txt =
              n.title.length > (main ? 18 : 19)
                ? n.title.slice(0, main ? 11 : 12) + "…" + n.title.slice(-5)
                : n.title;
            const labelY = main ? y + 64 : y + 46;
            return (
              <g
                key={i}
                {...action(() => (link ? select(link) : inspect(focus)))}
                aria-label={n.kind + " " + n.value}
                className="map-hit"
              >
                <title>
                  {n.kind} — {n.value}
                </title>
                {main && (
                  <circle
                    cx={x}
                    cy={y}
                    r={r + 9}
                    fill={color}
                    fillOpacity=".09"
                    stroke={color}
                    strokeOpacity=".2"
                  />
                )}
                <circle
                  cx={x}
                  cy={y}
                  r={r}
                  fill={main ? "#282443" : "#1a2233"}
                  stroke={main ? color : "#53647f"}
                  strokeWidth={main ? 2 : 1.5}
                />
                <Icon x={x - r / 2} y={y - r / 2} width={r} height={r} color={color} strokeWidth={1.8} />
                <text
                  x={x}
                  y={labelY}
                  textAnchor="middle"
                  fill="#f0f3ff"
                  fontWeight="600"
                  fontSize={main ? 18 : 15}
                  stroke="#101523"
                  strokeWidth={7}
                  paintOrder="stroke"
                >
                  {txt}
                </text>
                {main && (
                  <text
                    x={x}
                    y={labelY + 21}
                    textAnchor="middle"
                    fill="#9daac1"
                    fontSize={14}
                    stroke="#101523"
                    strokeWidth={6}
                    paintOrder="stroke"
                  >
                    {n.kind}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
