import "@testing-library/jest-dom/vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { userEvent } from "@testing-library/user-event";
import { renderToString } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { createSessionGate, defaultLabels, SignInWindow } from "./index.js";
import type { SessionGate, SignInResult, SignInWindowProps } from "./index.js";

const ALICE = { id: "user-alice", email: "alice@example.com" };
const THINGS = "https://api.example.com/things";
const TYPED = "made-up-pass";

const status = (code: number) => new Response(null, { status: code });
const result = (userId: string = ALICE.id) => ({ userId, accept: vi.fn<() => void>() });
const host = () => document.querySelector("[data-authkit-window]");

beforeEach(() => {
  vi.spyOn(window, "addEventListener");
});

afterEach(() => {
  for (const [type, listener, options] of vi.mocked(window.addEventListener).mock.calls) {
    if (type === "beforeunload") window.removeEventListener(type, listener, options);
  }
  vi.restoreAllMocks();
});

function signedIn(): SessionGate {
  const gate = createSessionGate();
  gate.setUser(ALICE);
  return gate;
}

async function endSession(gate: SessionGate) {
  await act(async () => {
    void gate.wrap(async () => status(401))(THINGS);
  });
}

async function holdWrite(gate: SessionGate) {
  const send = vi.fn<typeof fetch>().mockResolvedValueOnce(status(401)).mockResolvedValue(status(200));
  const answer = gate.wrap(send)(THINGS, { method: "POST", body: "lamp" });
  await screen.findByRole("dialog");
  return { send, answer };
}

function deferred() {
  let resolve!: (value: SignInResult) => void;
  const promise = new Promise<SignInResult>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function mount(props: Partial<SignInWindowProps> = {}, reactStrictMode = false) {
  const gate = signedIn();
  const signIn = vi.fn<SignInWindowProps["signIn"]>(async () => result());
  const onLeave = vi.fn<() => void>();
  const reload = vi.fn<() => void>();
  const view = render(
    <>
      <button type="button">Save</button>
      <SignInWindow gate={gate} signIn={signIn} onLeave={onLeave} reload={reload} {...props} />
    </>,
    { reactStrictMode },
  );
  const save = screen.getByRole("button", { name: "Save" });
  const user = userEvent.setup();
  return { gate, signIn, onLeave, reload, view, save, user };
}

async function signInAs(user: ReturnType<typeof userEvent.setup>) {
  await user.type(screen.getByLabelText("Password"), TYPED);
  await user.click(screen.getByRole("button", { name: "Sign in" }));
}

describe("SignInWindow", () => {
  it("opens a dialog on the body when the session ends", async () => {
    const { gate, view } = mount();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(host()).toBeNull();
    expect(view.container).not.toHaveAttribute("inert");

    await endSession(gate);

    const dialog = screen.getByRole("dialog", { name: "Your session has ended" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(dialog).toHaveAccessibleDescription("Sign in again to carry on where you were.");
    expect(host()?.parentElement).toBe(document.body);
    expect(view.container).not.toContainElement(dialog);
  });

  it("fills in the address, which can be changed, and focuses an empty password", async () => {
    const { gate, signIn, user } = mount();
    await endSession(gate);

    const email = screen.getByLabelText("Email");
    expect(email).toHaveValue(ALICE.email);
    expect(email).toHaveAttribute("type", "email");
    expect(email).toHaveAttribute("autocomplete", "username");
    expect(email).toBeRequired();
    expect(email).not.toHaveAttribute("name");

    const password = screen.getByLabelText("Password");
    expect(password).toHaveValue("");
    expect(password).toHaveAttribute("type", "password");
    expect(password).toHaveAttribute("autocomplete", "current-password");
    expect(password).toBeRequired();
    expect(password).not.toHaveAttribute("name");
    expect(password).toHaveFocus();

    await user.clear(email);
    await user.type(email, "alice.other@example.com");
    await signInAs(user);

    expect(signIn).toHaveBeenCalledWith("alice.other@example.com", TYPED);
  });

  it("makes the rest of the page inert while open", async () => {
    const { gate, view } = mount();

    await endSession(gate);
    expect(view.container).toHaveAttribute("inert");
    expect(host()).not.toHaveAttribute("inert");

    await act(() => gate.setUser(null));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(host()).toBeNull();
    expect(view.container).not.toHaveAttribute("inert");
  });

  it("gives the focus back when it closes, in strict mode too", async () => {
    const { gate, view, save } = mount({}, true);
    save.focus();

    await endSession(gate);
    expect(document.querySelectorAll("[data-authkit-window]")).toHaveLength(1);
    expect(screen.getByLabelText("Password")).toHaveFocus();

    await act(() => gate.setUser(null));
    expect(save).toHaveFocus();
    expect(host()).toBeNull();
    expect(view.container).not.toHaveAttribute("inert");
  });

  it("cannot be closed by Escape or a press outside", async () => {
    const keys = vi.fn();
    window.addEventListener("keydown", keys);
    onTestFinished(() => window.removeEventListener("keydown", keys));
    const { gate, onLeave, signIn, user } = mount();
    await endSession(gate);

    await user.keyboard("{Escape}");
    expect(keys).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog")).toBeInTheDocument();

    await user.click(document.querySelector(".aksw")!);
    const dialog = screen.getByRole("dialog");
    expect(dialog).toBeInTheDocument();
    expect(onLeave).not.toHaveBeenCalled();
    expect(signIn).not.toHaveBeenCalled();
    expect(within(dialog).getAllByRole("button").map((button) => button.textContent)).toEqual([
      "Sign in",
      defaultLabels.leave,
    ]);
  });

  it("sends the held save once after the same person signs in", async () => {
    const answered = result();
    const { gate, signIn, reload, user } = mount();
    signIn.mockResolvedValue(answered);
    const held = await holdWrite(gate);
    expect(held.send).toHaveBeenCalledTimes(1);

    await user.type(screen.getByLabelText("Password"), TYPED + "{Enter}");

    expect((await held.answer).status).toBe(200);
    expect(held.send).toHaveBeenCalledTimes(2);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(answered.accept).toHaveBeenCalledTimes(1);
    expect(reload).not.toHaveBeenCalled();
  });

  it("drops the held save and reloads when another person signs in", async () => {
    const bob = result("user-bob");
    const { gate, signIn, reload, user } = mount();
    signIn.mockResolvedValue(bob);
    const held = await holdWrite(gate);

    await signInAs(user);

    expect((await screen.findByRole("status")).textContent).toBe(defaultLabels.otherUser);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.queryByLabelText("Password")).toBeNull();
    expect(within(screen.getByRole("dialog")).queryByRole("button")).toBeNull();
    expect(reload).toHaveBeenCalledTimes(1);
    expect(bob.accept).not.toHaveBeenCalled();
    expect(held.send).toHaveBeenCalledTimes(1);
  });

  it("lets no leave-the-page prompt of the app run on that reload", async () => {
    const { gate, signIn, reload, user } = mount();
    const guard = vi.fn();
    window.addEventListener("beforeunload", guard);
    onTestFinished(() => window.removeEventListener("beforeunload", guard));
    reload.mockImplementation(() => {
      window.dispatchEvent(new Event("beforeunload", { cancelable: true }));
    });
    signIn.mockResolvedValue(result("user-bob"));
    await endSession(gate);

    await signInAs(user);
    await screen.findByRole("status");

    expect(reload).toHaveBeenCalledTimes(1);
    expect(guard).not.toHaveBeenCalled();
  });

  it("does nothing with a sign-in that answers after the app dropped the session", async () => {
    const pending = deferred();
    const { gate, signIn, reload, user } = mount();
    signIn.mockReturnValue(pending.promise);
    await endSession(gate);
    await signInAs(user);

    await act(() => gate.setUser(null));
    expect(screen.queryByRole("dialog")).toBeNull();

    const late = result();
    await act(async () => {
      pending.resolve(late);
    });
    expect(late.accept).not.toHaveBeenCalled();
    expect(reload).not.toHaveBeenCalled();
  });

  it.each([
    { name: "the default sentence", app: false, sentence: "Signing in did not work. Try again." },
    { name: "the app's sentence", app: true, sentence: "Wrong email or password." },
  ])("shows $name after a failed sign-in and stays open", async ({ app, sentence }) => {
    const errorText = app ? vi.fn((_error: unknown) => "Wrong email or password.") : undefined;
    const { gate, signIn, reload, user } = mount({ errorText });
    const refused = new Error("refused");
    signIn.mockRejectedValue(refused);
    await endSession(gate);

    await signInAs(user);

    expect((await screen.findByRole("alert")).textContent).toBe(sentence);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByLabelText("Password")).toHaveFocus();
    expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled();
    expect(reload).not.toHaveBeenCalled();
    if (errorText !== undefined) expect(errorText).toHaveBeenCalledWith(refused);
  });

  it("shows the default sentence and rethrows when the app's sentence throws", async () => {
    const thrown: unknown[] = [];
    const queue = queueMicrotask;
    vi.spyOn(globalThis, "queueMicrotask").mockImplementation((task) => {
      queue(() => {
        try {
          task();
        } catch (error) {
          thrown.push(error);
        }
      });
    });
    const failure = new Error("app failed");
    const errorText = vi.fn((_error: unknown) => {
      throw failure;
    });
    const { gate, signIn, reload, user } = mount({ errorText });
    signIn.mockRejectedValue(new Error("refused"));
    await endSession(gate);

    await signInAs(user);

    expect((await screen.findByRole("alert")).textContent).toBe(defaultLabels.failed);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toHaveFocus();
    expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled();
    expect(reload).not.toHaveBeenCalled();
    await waitFor(() => expect(thrown).toEqual([failure]));
  });

  it("shows the default sentence when the app's sentence is empty", async () => {
    const errorText = vi.fn((_error: unknown) => "");
    const { gate, signIn, user } = mount({ errorText });
    signIn.mockRejectedValue(new Error("refused"));
    await endSession(gate);

    await signInAs(user);

    expect((await screen.findByRole("alert")).textContent).toBe(defaultLabels.failed);
  });

  it("reloads the page once through its own reload when another person signs in", async () => {
    const reloadPage = vi.fn<() => void>();
    vi.stubGlobal("location", { ...window.location, reload: reloadPage });
    onTestFinished(() => {
      vi.unstubAllGlobals();
    });
    const gate = signedIn();
    const signIn = vi.fn<SignInWindowProps["signIn"]>(async () => result("user-bob"));
    const user = userEvent.setup();
    render(<SignInWindow gate={gate} signIn={signIn} onLeave={vi.fn<() => void>()} />);
    await holdWrite(gate);

    await signInAs(user);

    await waitFor(() => expect(reloadPage).toHaveBeenCalledTimes(1));
  });

  it("clears the password and locks the form while signing in", async () => {
    const { gate, signIn, user } = mount();
    signIn.mockRejectedValueOnce(new Error("refused")).mockReturnValueOnce(deferred().promise);
    await endSession(gate);
    await signInAs(user);
    await screen.findByRole("alert");

    await signInAs(user);

    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByLabelText("Password")).toHaveAttribute("readonly");
    expect(screen.getByLabelText("Email")).toHaveAttribute("readonly");
    expect(screen.getByRole("button", { name: "Signing in…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: defaultLabels.leave })).toBeDisabled();
    expect(signIn).toHaveBeenCalledTimes(2);
    expect(signIn).toHaveBeenLastCalledWith(ALICE.email, TYPED);
  });

  it("ignores a second submit while the first is out", async () => {
    const { gate, signIn, user } = mount();
    signIn.mockReturnValue(deferred().promise);
    await endSession(gate);
    await user.type(screen.getByLabelText("Password"), TYPED);
    const form = screen.getByLabelText("Password").closest("form")!;

    act(() => {
      fireEvent.submit(form);
      fireEvent.submit(form);
    });

    expect(signIn).toHaveBeenCalledTimes(1);
    expect(signIn).toHaveBeenCalledWith(ALICE.email, TYPED);
  });

  it("leaves on one press and gives the held save its 401", async () => {
    const { gate, onLeave, signIn, user } = mount();
    onLeave.mockImplementation(() => gate.setUser(null));
    const held = await holdWrite(gate);

    await user.click(screen.getByRole("button", { name: defaultLabels.leave }));

    expect(onLeave).toHaveBeenCalledTimes(1);
    expect(onLeave).toHaveBeenCalledWith();
    expect((await held.answer).status).toBe(401);
    expect(held.send).toHaveBeenCalledTimes(1);
    expect(signIn).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("takes the app's labels and class", async () => {
    const { gate } = mount({ labels: { title: "Signed out", submit: "Continue" }, className: "app-theme" });
    await endSession(gate);

    expect(screen.getByRole("dialog", { name: "Signed out" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continue" })).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toBeInTheDocument();
    expect(document.querySelector(".aksw")).toHaveClass("aksw", "app-theme");
  });

  it("carries its blur and print rules only while open", async () => {
    const { gate } = mount();
    expect(document.querySelector("style")).toBeNull();

    await endSession(gate);
    const css = document.querySelector("[data-authkit-window] style")?.textContent ?? "";
    for (const part of [
      "z-index: 2147483647;",
      "-webkit-backdrop-filter: blur(24px);",
      "\n  backdrop-filter: blur(24px);",
      "@supports not",
      "background: rgb(15 23 42);",
      "@media print",
      "body > :not([data-authkit-window])",
      "display: none !important;",
    ]) {
      expect(css).toContain(part);
    }

    await act(() => gate.setUser(null));
    expect(document.querySelector("style")).toBeNull();
  });

  it("renders nothing on the server and the window on a client that mounts late", async () => {
    const gate = signedIn();
    await endSession(gate);
    const element = <SignInWindow gate={gate} signIn={async () => result()} onLeave={() => {}} />;

    expect(renderToString(element)).toBe("");

    render(element);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("logs and stores nothing", async () => {
    const { gate, signIn, user } = mount();
    signIn.mockRejectedValueOnce(new Error("refused"));
    const send = vi.fn<typeof fetch>().mockResolvedValueOnce(status(401)).mockResolvedValue(status(200));
    await act(async () => {
      void gate.wrap(send)(THINGS);
    });
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((name) =>
      vi.spyOn(console, name).mockImplementation(() => {}),
    );

    await signInAs(user);
    await screen.findByRole("alert");
    await signInAs(user);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });
});
