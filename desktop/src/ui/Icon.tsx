import { Image, token } from "nsh";

const symbols = {
  shield: "M12 2 3.5 5v6c0 5.6 4 9.2 8.5 11 4.5-1.8 8.5-5.4 8.5-11V5L12 2 M8 11.8l2.6 2.6 5.6-5.6",
  idle: "M12 2 3.5 5v6c0 5.6 4 9.2 8.5 11 4.5-1.8 8.5-5.4 8.5-11V5L12 2 M9 12h6",
  lock: "M6 10h12q2 0 2 2v8q0 2-2 2H6q-2 0-2-2v-8q0-2 2-2M7 10V7a5 5 0 1 1 10 0v3M12 15v2",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6",
  copy: "M6 8h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2M9 5V4a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2",
  next: "m9 6 6 6-6 6",
  down: "m6 9 6 6 6-6",
  back: "M20 12H4m7-7-7 7 7 7",
  server: "M4 3h16q2 0 2 2v3q0 2-2 2H4q-2 0-2-2V5q0-2 2-2M4 14h16q2 0 2 2v3q0 2-2 2H4q-2 0-2-2v-3q0-2 2-2M6.5 6.5h.1M6.5 17.5h.1",
  globe: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2c-5 4-5 16 0 20 5-4 5-16 0-20",
  terminal: "M4 3h16a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2M6 8l4 4-4 4m7-1h4",
  branch: "M6 3v12m0 0c10 0 12-4 12-6M9 18a3 3 0 1 1-6 0 3 3 0 1 1 6 0M21 6a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
  activity: "M2 12h5L10 3l4 18 3-9h5",
  user: "M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0",
  settings: "M10 2h4l1 3 2 .9 3-.3 2 3.5-2 2v2l2 2-2 3.5-3-.5-2 .9-1 3h-4l-1-3-2-.9-3 .5-2-3.5 2-2v-2l-2-2 2-3.5 3 .3 2-.9z M15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0",
};

export type SymbolName = keyof typeof symbols;

export function Icon(props: {
  name: SymbolName;
  size?: number;
  color?: "foreground" | "primary" | "primary-foreground" | "muted-foreground";
}) {
  const svg = () => `<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24">
    <path d="${symbols[props.name]}" stroke="${token(props.color ?? "foreground")}"
    stroke-width="1.7" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  return <Image
    style={{ width: props.size ?? 18, height: props.size ?? 18 }}
    src={"data:image/svg+xml," + encodeURIComponent(svg())}
    fadeDuration={0}
  />;
}
