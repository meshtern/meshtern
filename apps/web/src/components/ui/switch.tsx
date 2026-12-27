import type { ComponentProps } from "react";
import * as Root from "@radix-ui/react-switch";

export function Switch(props: ComponentProps<typeof Root.Root>) {
  return <Root.Root className="switch" {...props}><Root.Thumb /></Root.Root>;
}
