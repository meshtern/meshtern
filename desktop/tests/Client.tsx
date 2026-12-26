import { mount } from "nsh";
import { Employee } from "../Employee";
import { createModel } from "../src/model";
import { post } from "../src/service";

function Client() {
  const model = createModel(command => post(command, { port: 49116, token: "test" }));
  return <Employee model={model} />;
}

mount(Client);
