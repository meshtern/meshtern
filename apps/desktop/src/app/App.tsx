import { mount } from "nsh";
import { Employee } from "./Employee";
import { createModel } from "../lib/model";
import { call } from "../lib/service";

function App() {
  const model = createModel(call);
  return <Employee model={model} />;
}

mount(App);
