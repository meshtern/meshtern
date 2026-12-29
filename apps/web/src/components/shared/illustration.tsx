import { ArrowLeftRight, ArrowRight, Server, UsersRound } from "lucide-react";

export function AccessPath({ source, target, bidirectional }: { source: string; target: string; bidirectional: boolean }) {
  return <div data-slot="scene" className="grid grid-cols-[minmax(0,1fr)_32px_minmax(0,1fr)] items-center gap-2 text-center
    [&_svg]:mx-auto [&_svg]:text-secondary-foreground [&_strong_svg]:mb-2 [&_strong_svg]:size-7">
    <strong data-slot="caption" className="truncate max-[761px]:text-[12px]" title={source}><UsersRound />{source}</strong>
    {bidirectional ? <ArrowLeftRight /> : <ArrowRight />}
    <strong data-slot="caption" className="truncate max-[761px]:text-[12px]" title={target}><Server />{target}</strong>
  </div>;
}
