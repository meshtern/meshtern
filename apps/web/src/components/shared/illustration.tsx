import { ArrowLeftRight, ArrowRight, Server, UsersRound } from "lucide-react";

export function AccessPath({ source, target, bidirectional }: { source: string; target: string; bidirectional: boolean }) {
  return <div className="scene">
    <strong className="caption" title={source}><UsersRound />{source}</strong>
    {bidirectional ? <ArrowLeftRight /> : <ArrowRight />}
    <strong className="caption" title={target}><Server />{target}</strong>
  </div>;
}
