import { useMemo } from "react";
import { qrSvgPath } from "@/lib/qr";

export function Qr({ value, label, overflow }: { value: string; label: string; overflow?: string }) {
  const path = useMemo(() => {
    try {
      return qrSvgPath(value);
    } catch (error) {
      if (error instanceof RangeError) return null;
      throw error;
    }
  }, [value]);
  if (!path) return overflow ? <small>{overflow}</small> : null;
  return <svg role="img" aria-label={label} viewBox={`0 0 ${path.size} ${path.size}`}
    className="mx-auto w-72 max-w-full rounded-lg bg-white p-3 text-black" shapeRendering="crispEdges">
    <path d={path.d} className="fill-current" />
  </svg>;
}
