export const row = "flex flex-wrap items-center gap-2.5";
export const grow = "min-w-0 flex-[1_1_120px] wrap-anywhere";
export const iconTile = "grid size-8 shrink-0 place-items-center rounded-lg bg-brand-soft text-brand";
export const identity = "flex items-center gap-2.5";
export const tag = "max-w-full border-border bg-muted/60 text-secondary-foreground wrap-anywhere whitespace-normal tabular-nums";
export const pageTitle = `${row} mb-4 min-h-9 lg:mb-5`;
export const filterBar = `${row} mb-4`;
export const toolbar = `${filterBar} max-[961px]:mb-3`;
export const notice = `${row} mt-3 mb-5 rounded-md bg-muted p-3 wrap-anywhere text-secondary-foreground`;
export const properties = "grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2.5 tabular-nums";

export const fields = "grid grid-cols-[100%] gap-4";
export const split = `${fields} min-[761px]:grid-cols-2`;
export const feature = "flex flex-row items-center gap-2.5 border-b py-3.5 [&_svg]:mr-1 [&_svg]:text-secondary-foreground";
export const details = "min-w-0 border-t pt-2.5 open:grid open:grid-cols-[100%] open:gap-4";
export const summary = "py-[.45em] font-medium text-secondary-foreground hover:text-foreground";
export const formFoot = "mt-5 flex flex-wrap items-center justify-end gap-[.75em]";

export const records = "my-4 grid grid-cols-[100%] [&>*+*]:border-t in-[[data-slot=card]]:my-0 in-[[data-slot=modal-body]]:my-0";
export const compactRecords = `${records} max-h-[34vh] overflow-auto overscroll-contain`;
export const record = [
  "flex flex-wrap items-center gap-3 px-4 py-3 text-left hover:bg-muted [&>svg]:text-secondary-foreground",
  "in-[[data-slot=card]]:px-0 in-[[data-slot=card]]:last:pb-0 in-[[data-slot=modal-body]]:px-0",
  "nth-[n+51]:[content-visibility:auto] nth-[n+51]:[contain-intrinsic-block-size:auto_64px]",
].join(" ");

export const tabs = [
  "inline-flex w-fit max-w-full flex-wrap items-center gap-0.5 rounded-lg border bg-muted/70 p-0.5",
  "[&>button[aria-pressed=true]]:bg-card [&>button[aria-pressed=true]]:text-brand [&>button[aria-pressed=true]]:shadow-xs",
].join(" ");

export function statusDot(online: boolean) {
  return `inline-block size-2 flex-none rounded-full ${online ? "bg-ok" : "bg-offline"}`;
}
