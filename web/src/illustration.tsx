import { ArrowRight, Server, UsersRound } from "lucide-react";

export function AccessPath({ source, target }: { source: string; target: string }) {
  return <div className="scene">
    <strong className="caption" title={source}><UsersRound />{source}</strong>
    <ArrowRight />
    <strong className="caption" title={target}><Server />{target}</strong>
  </div>;
}
