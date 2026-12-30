import * as layout from "./layout";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import type { Telemetry, TimeRange } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Alert, errorText, useBoard, useText } from "./ui";

const ranges = ["24h", "7d", "30d"] as const;
const days = { "24h": 1, "7d": 7, "30d": 30 };
const valueFormat = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });

interface Sample {
  time: number;
  first: number | null;
  second: number | null;
}

export function ProgressStrip({ percent }: { percent: number }) {
  return <svg aria-hidden="true" viewBox="0 0 100 4" preserveAspectRatio="none"
    className="block h-1 w-full overflow-hidden rounded-full text-muted">
    <rect width="100" height="4" className="fill-current" />
    <rect width={percent} height="4" className="fill-ok" />
  </svg>;
}

export function TelemetryChart({ satelliteId, className }: { satelliteId?: string; className: string }) {
  const { request, data } = useBoard();
  const t = useText();
  const [range, setRange] = useState<TimeRange>("24h");
  const [telemetry, setTelemetry] = useState<Telemetry>();
  const [error, setError] = useState("");
  const timestamp = data.telemetry?.fleet.ts_ms;

  useEffect(() => {
    const controller = new AbortController();
    const query = new URLSearchParams({ range });
    if (satelliteId) query.set("satellite", satelliteId);
    request<Telemetry>(`/telemetry?${query}`, { signal: controller.signal }).then(result => {
      setTelemetry(result);
      setError("");
    }).catch(failure => { if (!controller.signal.aborted) setError(errorText(t, failure)); });
    return () => controller.abort();
  }, [request, range, satelliteId, timestamp, t]);

  const title = satelliteId ? t("satelliteTrend") : t("connectionTrend");
  const labels = satelliteId ? [t("latency"), t("load")] : [t("p2pDirect"), t("satelliteRelay")];
  const series = telemetry?.range === range ? telemetry : undefined;
  const points: Sample[] = satelliteId
    ? (series?.satellites[satelliteId] ?? []).map(p => ({ time: p.ts_ms, first: p.latency_ms, second: p.load_pct }))
    : (series?.fleet ?? []).map(p => ({ time: p.ts_ms, first: p.p2p_peers, second: p.relay_peers }));
  const relay = satelliteId ? series?.satellites[satelliteId] : series?.fleet;
  return <>
    <Alert message={error} />
    <div className={className} aria-busy={!series && !error}>
      <Trend title={title} labels={labels} range={range} points={points} latency={!!satelliteId}>
        <div className={layout.tabs} role="group" aria-label={t("timeRange")}>
          {ranges.map(item => <Button key={item} size="sm" variant="ghost" aria-pressed={range === item}
            className="h-7 rounded-sm px-3 aria-pressed:bg-card aria-pressed:text-foreground aria-pressed:shadow-xs"
            onClick={() => setRange(item)}>{item}</Button>)}
        </div>
      </Trend>
      <Trend title={t("throughput.title")} labels={[t("throughput.rx"), t("throughput.tx")]}
        range={range} throughput points={(relay ?? []).map(p => ({
          time: p.ts_ms, first: p.relay_rx_bps ?? null, second: p.relay_tx_bps ?? null,
        }))} />
    </div>
  </>;
}

export function formatRate(bytes: number) {
  const units = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"];
  const index = Math.min(units.length - 1, Math.floor(Math.log10(Math.max(1, bytes)) / 3));
  return valueFormat.format(bytes / 1000 ** index) + "\u00a0" + units[index];
}

function Trend({ points, labels, title, range, children, latency, throughput }: {
  points: Sample[]; labels: string[]; title: string; range: TimeRange;
  children?: ReactNode; latency?: boolean; throughput?: boolean;
}) {
  const t = useText();
  const gradient = useId();
  const [cursor, setCursor] = useState<number>();
  useEffect(() => setCursor(undefined), [range]);
  const [width, setWidth] = useState(360);
  const canvas = useRef<SVGSVGElement>(null);
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(canvas.current!);
    return () => observer.disconnect();
  }, []);
  const latest = points.at(-1);
  const hasValues = points.some(p => p.first !== null || p.second !== null);
  const max = Math.max(1, ...points.map(p => Math.max(p.first ?? 0, latency ? 0 : p.second ?? 0)));
  const ceiling = Math.ceil(max / 4) * 4;
  const lines = [
    { key: "first", stroke: "stroke-ok", fill: "fill-ok", color: "var(--status-ok)", opacity: 0.18,
      dash: undefined, limit: ceiling, suffix: latency ? "\u00a0ms" : "" },
    { key: "second", stroke: "stroke-indigo-500 in-data-[theme=dark]:stroke-indigo-400",
      fill: "fill-indigo-500 in-data-[theme=dark]:fill-indigo-400", color: "currentColor", opacity: 0.10,
      dash: "5 3", limit: latency ? 100 : ceiling, suffix: latency ? "%" : "" },
  ] as const;
  const left = throughput ? 86 : latency ? 55 : 40;
  const right = width - (latency ? 40 : 22);
  const bottom = width < 400 ? 104 : 124;
  const duration = days[range] * 86400000;
  const start = (latest?.time ?? 0) - duration;
  const x = (time: number) => left + (time - start) / duration * (right - left);
  const y = (value: number, limit: number) => bottom - value / limit * (bottom - 12);
  const format = (value: number | null, suffix: string) => {
    if (value === null) return "—";
    return throughput ? formatRate(value) : valueFormat.format(value) + suffix;
  };
  const timeFormat = new Intl.DateTimeFormat(document.documentElement.lang, range === "24h"
    ? { hour: "2-digit", minute: "2-digit", hourCycle: "h23" } : { month: "2-digit", day: "2-digit" });
  const ticks = right - left < 120 ? 1 : width < 500 ? 2 : 6;
  const hovered = cursor === undefined ? undefined : points[cursor];
  const series = lines.map(line => {
    const stroke: string[] = [];
    const area: string[] = [];
    points.forEach((point, index) => {
      const value = point[line.key];
      if (value === null) return;
      const startSegment = points[index - 1]?.[line.key] == null;
      const position = x(point.time);
      const coordinates = position + " " + y(value, line.limit);
      stroke.push((startSegment ? "M" : "L") + coordinates);
      if (startSegment) area.push("M" + position + " " + bottom);
      area.push("L" + coordinates);
      if (points[index + 1]?.[line.key] == null) area.push("V" + bottom + "Z");
    });
    return { ...line, path: stroke.join(" "), area: area.join(" "), id: gradient + line.key };
  });
  return <section aria-label={title} className="min-w-0 space-y-2.5 tabular-nums">
    <div className="flex min-h-8 flex-wrap items-center justify-between gap-2">
      <h2 className="m-0">{title}</h2>
      {children}
    </div>
    <div className="flex flex-wrap gap-2 text-[13px] text-secondary-foreground">
      {lines.map((line, index) => <span key={line.key} className="inline-flex flex-wrap items-center gap-2 rounded-full bg-muted/70 px-2.5 py-1">
        <svg width="21" height="2" aria-hidden="true">
          <path d="M0 1H21" className={line.stroke} strokeWidth="1.5" strokeDasharray={line.dash} />
        </svg>
        {labels[index]}<strong className="text-foreground">{format(latest?.[line.key] ?? null, line.suffix)}</strong>
      </span>)}
    </div>
    <svg ref={canvas} width="100%" height={bottom + 28} role="img" aria-label={title} tabIndex={points.length ? 0 : -1}
      className="block cursor-crosshair rounded-sm fill-secondary-foreground text-xs"
      onPointerMove={event => {
        if (!points.length) return;
        const position = event.clientX - event.currentTarget.getBoundingClientRect().left;
        setCursor(points.reduce((best, point, i) =>
          Math.abs(x(point.time) - position) < Math.abs(x(points[best].time) - position) ? i : best, 0));
      }}
      onFocus={() => setCursor(points.length - 1)} onBlur={() => setCursor(undefined)}
      onPointerLeave={() => setCursor(undefined)} onKeyDown={event => {
        if (["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) event.preventDefault();
        if (event.key === "Home") setCursor(0);
        if (event.key === "End") setCursor(points.length - 1);
        if (event.key === "Escape") setCursor(undefined);
        if (event.key === "ArrowLeft") setCursor(Math.max(0, (cursor ?? points.length) - 1));
        if (event.key === "ArrowRight") setCursor(Math.min(points.length - 1, (cursor ?? -1) + 1));
      }}>
      <defs className="text-indigo-500 in-data-[theme=dark]:text-indigo-400">
        {series.map(line => <linearGradient key={line.key} id={line.id} x1="0" y1="0" x2="0" y2="1">
          <stop stopColor={line.color} stopOpacity={line.opacity} />
          <stop offset="1" stopColor={line.color} stopOpacity="0" />
        </linearGradient>)}
      </defs>
      {[0, 1, 2, 3, 4].map(i => <g key={i} transform={`translate(0 ${y(i, 4)})`}>
        <path d={`M${left} 0H${right}`} className="stroke-border/80" strokeDasharray="4 4" />
        <text x={left - 9} y="4" textAnchor="end">{format(i * ceiling / 4, lines[0].suffix)}</text>
        {latency && <text x={right + 7} y="4">{i * 25}%</text>}
      </g>)}
      {latest && Array.from({ length: ticks + 1 }, (_, i) => {
        const time = start + duration * i / ticks;
        return <text key={i} textAnchor="middle" x={x(time)} y={bottom + 21}>{timeFormat.format(time)}</text>;
      })}
      {points.length > 0 && (!hasValues || points.length === 1) && <text x="50%" y={y(2, 4) + 4}
        textAnchor="middle" className="stroke-card" strokeWidth="8" paintOrder="stroke">
        {hasValues ? t("firstTelemetrySample") : t("noTelemetry")}
      </text>}
      {series.map(line => <path key={line.key} d={line.area} fill={`url(#${line.id})`} />)}
      {series.map(line =>
        <g key={line.key} className={line.stroke} strokeWidth="1.5" strokeLinejoin="round">
          <path d={line.path} fill="none" strokeDasharray={line.dash} />
          {points.map((point, index) => {
            const value = point[line.key];
            if (value === null) return null;
            if (points[index + 1]?.[line.key] != null && points[index - 1]?.[line.key] != null) return null;
            return <circle key={point.time} cx={x(point.time)} cy={y(value, line.limit)}
              r={line.key === "first" ? 3.5 : 2} className="fill-card" />;
          })}
        </g>)}
      {hovered && <g role="tooltip" className="pointer-events-none">
        <path d={`M${x(hovered.time)} 8V${bottom}`} className="stroke-muted-foreground" strokeDasharray="3 3" />
        <g transform={`translate(${Math.min(width - 174, Math.max(0, x(hovered.time) - 86))} 16)`}>
          <rect width="174" height="80" rx="6" className="fill-card stroke-border" />
          <text x="12" y="20">{new Date(hovered.time).toLocaleString(document.documentElement.lang)}</text>
          {lines.map((line, index) => <g key={line.key} transform={`translate(12 ${42 + index * 21})`}>
            <circle cy="-4" r="3" className={line.fill} />
            <text x="10" className="fill-foreground">{labels[index]}</text>
            <text x="150" textAnchor="end" className="fill-foreground">{format(hovered[line.key], line.suffix)}</text>
          </g>)}
        </g>
      </g>}
    </svg>
  </section>;
}
