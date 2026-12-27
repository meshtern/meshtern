import type { ComponentProps } from "react";
import * as Root from "@radix-ui/react-checkbox";
import { Check } from "lucide-react";

export function Checkbox(props: ComponentProps<typeof Root.Root>) {
  return <Root.Root className="checkbox" {...props}><Root.Indicator><Check /></Root.Indicator></Root.Root>;
}
