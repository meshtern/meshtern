import { CircleAlert } from "lucide-react";

export function Alert({ message }: { message: string }) {
  return message ? <div role="alert" className="error"><CircleAlert />{message}</div> : null;
}
