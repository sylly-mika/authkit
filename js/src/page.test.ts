import { afterEach, expect, it, vi } from "vitest";
import { coverPage, reloadPage } from "./page.js";

const cleanups: Array<() => void> = [];

afterEach(() => {
  cleanups.splice(0).forEach((cleanup) => cleanup());
  document.body.replaceChildren();
  vi.unstubAllGlobals();
});

function child(): HTMLDivElement {
  const element = document.createElement("div");
  document.body.append(element);
  return element;
}

function field(): { keep: HTMLDivElement; input: HTMLInputElement } {
  const keep = child();
  const input = document.createElement("input");
  keep.append(input);
  return { keep, input };
}

function cover(keep: HTMLElement): () => void {
  const release = coverPage(keep);
  cleanups.push(release);
  return release;
}

function listen(target: EventTarget, type: string, listener: EventListener, capture = false): void {
  target.addEventListener(type, listener, capture);
  cleanups.push(() => target.removeEventListener(type, listener, capture));
}

function press(target: EventTarget, type: string, key: string): KeyboardEvent {
  const event = new KeyboardEvent(type, { key, bubbles: true, cancelable: true });
  target.dispatchEvent(event);
  return event;
}

const inert = (element: Element) => element.hasAttribute("inert");
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

it("makes every other child of body inert", () => {
  const app = child();
  const portal = child();
  const keep = child();
  cover(keep);
  expect(inert(app)).toBe(true);
  expect(inert(portal)).toBe(true);
  expect(inert(keep)).toBe(false);
});

it("makes a child added later inert, but not the kept element", async () => {
  const keep = child();
  cover(keep);
  const late = child();
  document.body.append(keep);
  await tick();
  expect(inert(late)).toBe(true);
  expect(inert(keep)).toBe(false);
});

it("leaves inert that was there before", () => {
  const own = child();
  own.setAttribute("inert", "");
  const app = child();
  const keep = child();
  const release = cover(keep);
  expect(inert(app)).toBe(true);
  release();
  expect(inert(own)).toBe(true);
  expect(inert(app)).toBe(false);
  expect(inert(keep)).toBe(false);
});

it("unmarks a late child and marks nothing after release", async () => {
  const keep = child();
  const release = cover(keep);
  const late = child();
  await tick();
  expect(inert(late)).toBe(true);
  release();
  expect(inert(late)).toBe(false);
  const after = child();
  await tick();
  expect(inert(after)).toBe(false);
});

it("unmarks an element the page removed while covered", () => {
  const app = child();
  const keep = child();
  const release = cover(keep);
  expect(inert(app)).toBe(true);
  app.remove();
  release();
  expect(inert(app)).toBe(false);
});

it.each(["keydown", "keyup", "keypress"])("keeps %s from the page", (type) => {
  const { keep, input } = field();
  const onWindow = vi.fn();
  const onDocument = vi.fn();
  const later = vi.fn();
  listen(window, type, onWindow);
  listen(document, type, onDocument);
  cover(keep);
  listen(window, type, later, true);
  press(input, type, "a");
  press(document.body, type, "a");
  expect(onWindow).not.toHaveBeenCalled();
  expect(onDocument).not.toHaveBeenCalled();
  expect(later).not.toHaveBeenCalled();
});

it("cancels Escape and no other key", () => {
  const { keep, input } = field();
  cover(keep);
  for (const type of ["keydown", "keyup", "keypress"]) {
    expect(press(input, type, "Escape").defaultPrevented).toBe(true);
    for (const key of ["a", "Tab", "Enter"]) {
      expect(press(input, type, key).defaultPrevented).toBe(false);
    }
  }
});

it("gives the keys back on release", () => {
  const { keep, input } = field();
  const onWindow = vi.fn();
  for (const type of ["keydown", "keyup", "keypress"]) {
    listen(window, type, onWindow);
  }
  const release = cover(keep);
  press(input, "keydown", "Escape");
  expect(onWindow).not.toHaveBeenCalled();
  release();
  const events = ["keydown", "keyup", "keypress"].map((type) => press(input, type, "Escape"));
  expect(onWindow).toHaveBeenCalledTimes(3);
  for (const event of events) {
    expect(event.defaultPrevented).toBe(false);
  }
});

it("reloads once, past the page's own leave prompt", () => {
  const leavePrompt = vi.fn((event: Event) => event.preventDefault());
  listen(window, "beforeunload", leavePrompt);
  const leaving = new Event("beforeunload", { cancelable: true });
  const reload = vi.fn(() => {
    window.dispatchEvent(leaving);
  });
  reloadPage(reload);
  expect(reload).toHaveBeenCalledTimes(1);
  expect(leavePrompt).not.toHaveBeenCalled();
  expect(leaving.defaultPrevented).toBe(false);
});

it("reloads through location.reload by default", () => {
  const fakeLocation = { reload: vi.fn() };
  vi.stubGlobal("location", fakeLocation);
  reloadPage();
  expect(fakeLocation.reload).toHaveBeenCalledTimes(1);
  expect(fakeLocation.reload.mock.contexts[0]).toBe(fakeLocation);
});
