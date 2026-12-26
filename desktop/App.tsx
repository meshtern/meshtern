import { mount } from "nsh";
import { Employee } from "./Employee";
import { createModel } from "./src/model";
import { call } from "./src/service";

function App() {
  const model = createModel(call);
  return <Employee model={model} />;
}

mount(App);
