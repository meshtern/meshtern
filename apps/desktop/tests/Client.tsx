import { mount } from "nsh";
import { Employee } from "../src/app/Employee";
import { createModel } from "../src/lib/model";
import { post } from "../src/lib/service";

function Client() {
  const model = createModel(command => post(command, { port: 49116, token: "test" }));
  return <Employee model={model} />;
}

mount(Client);
