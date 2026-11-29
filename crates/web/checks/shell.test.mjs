// node --test crates/web/checks/
// static/shell.js before and after the app's first lookup: the user menu
// button comes from the remembered account as soon as the real shell's slot
// is there, whether or not that lookup answers (e2e14-tun: a failed startup
// lookup left the header without its menu, so no way to sign out).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const SRC = readFileSync(new URL("../static/shell.js", import.meta.url), "utf8");

/** Runs shell.js with `hint` stored; `render()` adds the real shell's slot. */
function boot(hint) {
  const store = new Map(hint ? [["tunnel-shell", hint]] : []);
  const observers = [];
  let slot = null;
  const root = { dataset: {}, style: { setProperty() {} } };
  const document = {
    documentElement: root,
    activeElement: null,
    getElementById: (id) => (id === "menu-wrap" ? slot : null),
    addEventListener() {},
  };
  const newSlot = () => {
    let html = "";
    return {
      get innerHTML() {
        return html;
      },
      set innerHTML(v) {
        html = v;
        this.firstChild = { children: [{}, {}], focus() {} };
      },
      contains: () => false,
    };
  };
  const ctx = {
    document,
    localStorage: {
      getItem: (k) => store.get(k) ?? null,
      setItem: (k, v) => store.set(k, v),
      removeItem: (k) => store.delete(k),
    },
    location: { pathname: "/tunnels" },
    addEventListener() {},
    MutationObserver: class {
      constructor(cb) {
        this.cb = cb;
        this.on = false;
      }
      observe() {
        this.on = true;
        observers.push(this);
      }
      disconnect() {
        this.on = false;
      }
    },
  };
  ctx.globalThis = ctx;
  vm.runInNewContext(SRC, ctx);
  return {
    root,
    store,
    shell: ctx.tunnelShell,
    slot: () => slot,
    render() {
      slot = newSlot();
      for (const o of [...observers]) if (o.on) o.cb();
    },
  };
}

test("a failed first lookup still gets the remembered account's menu in the real shell", () => {
  const page = boot("admin:ann");
  assert.equal(page.root.dataset.bootNav, "in");
  // The app renders its shell without an answer (429, offline, 5xx).
  page.render();
  const html = page.slot().innerHTML;
  assert.ok(html.includes('id="menu-button"') && html.includes("user-menu-btn"), html);
  assert.equal(page.slot().firstChild.title, "ann");
  assert.equal(page.slot().firstChild.children[1].textContent, "ann");
});

test("signed out last time, the real shell gets the theme button", () => {
  const page = boot("");
  assert.equal(page.root.dataset.bootNav, "none");
  page.render();
  assert.ok(page.slot().innerHTML.includes("theme-btn"));
});

test("an answer redraws the menu and keeps the nav flag the app reads in step", () => {
  const page = boot("member:ann");
  page.render();
  page.shell.forget();
  assert.equal(page.root.dataset.bootNav, "none", "signed out: the shell drops its nav");
  assert.ok(page.slot().innerHTML.includes("theme-btn"));
  assert.equal(page.store.has("tunnel-shell"), false);
  page.shell.remember("owner", "bob", "bob@example.com");
  assert.equal(page.root.dataset.bootNav, "in");
  assert.equal(page.store.get("tunnel-shell"), "owner:bob");
  assert.equal(page.slot().firstChild.title, "bob");
});

test("a hint that is not an account draws nothing signed in", () => {
  const page = boot("root:<img>");
  page.render();
  assert.equal(page.root.dataset.bootNav, "none");
  assert.ok(page.slot().innerHTML.includes("theme-btn"));
});
