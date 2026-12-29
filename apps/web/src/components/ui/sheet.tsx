import { Dialog, type DialogProps } from "./dialog";

export function Sheet(props: DialogProps) {
  return <Dialog {...props} slot="sheet"
    className="inset-y-0 right-0 left-auto m-0 h-dvh max-h-dvh w-[min(420px,100vw)] rounded-none border-0 border-l shadow-lg backdrop:bg-overlay/50 min-[1480px]:backdrop:bg-transparent
      max-[761px]:pt-[max(4px,env(safe-area-inset-top))] max-[761px]:pb-[max(4px,env(safe-area-inset-bottom))]
      motion-safe:animate-[slide-in_.18s_ease-out] [&_[role=tablist]]:gap-3 [&_[role=tab]]:text-[13px]" />;
}
