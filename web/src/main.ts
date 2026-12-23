import { mount } from "svelte";
import App from "./App.svelte";
import "./app.css";
import { app } from "./lib/app.svelte";

async function start() {
  try {
    await app.loadSession();
  } catch {
    app.offline = true;
    setTimeout(start, 3000);
  }
}
void start();
mount(App, { target: document.getElementById("app")! });
