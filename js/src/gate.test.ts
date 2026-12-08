// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";
import { createSessionGate } from "./index.js";
import type { SessionGate, SessionUser } from "./index.js";

const ALICE: SessionUser = { id: "user-alice", email: "alice@example.com" };
const NEW_EMAIL = "alice.new@example.com";
const THINGS = "https://api.example.com/things";
const SIGN_IN = "https://api.example.com/auth/login";
const POST: RequestInit = { method: "POST", body: "lamp" };

function reply(status: number): Response {
  return new Response(null, { status });
}

function answering(response: Response) {
  return vi.fn<typeof fetch>(async () => response);
}

function signedIn(ignore?: (url: string) => boolean): SessionGate {
  const gate = createSessionGate({ ignore });
  gate.setUser(ALICE);
  return gate;
}

async function endSession(gate: SessionGate): Promise<void> {
  void gate.wrap(answering(reply(401)))(THINGS);
  await new Promise((resolve) => setTimeout(resolve, 0));
}

async function settled(promise: Promise<unknown>): Promise<boolean> {
  let done = false;
  const mark = () => {
    done = true;
  };
  promise.then(mark, mark);
  await new Promise((resolve) => setTimeout(resolve, 0));
  return done;
}

describe("createSessionGate", () => {
  it("passes every call through while nobody is signed in", async () => {
    const gate = createSessionGate();
    gate.setUser(ALICE);
    gate.setUser(null);
    const listener = vi.fn();
    gate.subscribe(listener);
    const answer = reply(401);
    const init = { ...POST };
    const send = answering(answer);
    expect(await gate.wrap(send)(THINGS, init)).toBe(answer);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0][0]).toBe(THINGS);
    expect(send.mock.calls[0][1]).toBe(init);
    expect(gate.ended()).toBeNull();
    expect(listener).not.toHaveBeenCalled();
    const failure = new TypeError("offline");
    const failing = vi.fn<typeof fetch>(async () => {
      throw failure;
    });
    await expect(gate.wrap(failing)(THINGS, init)).rejects.toBe(failure);
  });

  it.each([SIGN_IN, new URL(SIGN_IN), new Request(SIGN_IN, { method: "POST", body: "lamp" })])(
    "passes an ignored URL through, even after the session ended (input %#)",
    async (input) => {
      const ignore = vi.fn((url: string) => url.includes("/auth/"));
      const gate = signedIn(ignore);
      const init = { method: "POST" };
      const refused = await gate.wrap(answering(reply(401)))(input, init);
      expect(refused.status).toBe(401);
      expect(gate.ended()).toBeNull();
      await endSession(gate);
      const sent = answering(reply(200));
      const response = await gate.wrap(sent)(input, init);
      expect(response.status).toBe(200);
      expect(sent).toHaveBeenCalledTimes(1);
      expect(sent.mock.calls[0][0]).toBe(input);
      expect(sent.mock.calls[0][1]).toBe(init);
      expect(ignore).toHaveBeenLastCalledWith(SIGN_IN);
    },
  );

  it.each<[string, number]>([
    ["GET", 200],
    ["GET", 403],
    ["POST", 201],
    ["POST", 204],
    ["POST", 403],
    ["POST", 500],
  ])("hands any answer but 401 to the caller and holds nothing (%s %i)", async (method, status) => {
    const gate = signedIn();
    const listener = vi.fn();
    gate.subscribe(listener);
    const answer = reply(status);
    const send = answering(answer);
    expect(await gate.wrap(send)(THINGS, { method })).toBe(answer);
    expect(send).toHaveBeenCalledTimes(1);
    expect(gate.ended()).toBeNull();
    expect(listener).not.toHaveBeenCalled();
  });

  it.each(["GET", "POST"])("hands an error thrown by send to the caller and holds nothing (%s)", async (method) => {
    const gate = signedIn();
    const failure = new TypeError("offline");
    const send = vi.fn<typeof fetch>(async () => {
      throw failure;
    });
    await expect(gate.wrap(send)(THINGS, { method })).rejects.toBe(failure);
    expect(gate.ended()).toBeNull();
  });

  it.each(["GET", "HEAD", "OPTIONS", "get"])(
    "holds a read refused 401, sends it again on the same person's resume and reports the ended session (%s)",
    async (method) => {
      const gate = signedIn();
      const listener = vi.fn();
      gate.subscribe(listener);
      const init = { method };
      const send = vi.fn<typeof fetch>().mockResolvedValueOnce(reply(401)).mockResolvedValueOnce(reply(200));
      const read = gate.wrap(send)(THINGS, init);
      expect(await settled(read)).toBe(false);
      expect(send).toHaveBeenCalledTimes(1);
      expect(send.mock.calls[0][0]).toBe(THINGS);
      expect(send.mock.calls[0][1]).toBe(init);
      expect(gate.ended()).toStrictEqual(ALICE);
      expect(listener).toHaveBeenCalledTimes(1);
      expect(gate.resume(ALICE.id)).toBe(true);
      expect((await read).status).toBe(200);
      expect(send).toHaveBeenCalledTimes(2);
    },
  );

  it.each(["POST", "PUT", "PATCH", "DELETE", "patch"])(
    "holds a write answered 401 and reports whose session ended (%s)",
    async (method) => {
      const gate = signedIn();
      const listener = vi.fn();
      gate.subscribe(listener);
      const send = answering(reply(401));
      const held = gate.wrap(send)(THINGS, { method });
      expect(await settled(held)).toBe(false);
      expect(send).toHaveBeenCalledTimes(1);
      expect(gate.ended()).toStrictEqual(ALICE);
      expect(listener).toHaveBeenCalledTimes(1);
    },
  );

  const json: RequestInit = {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: '{"name":"lamp"}',
  };

  it.each([
    ["a URL string with init", (gate: SessionGate, send: typeof fetch) => gate.wrap(send)(THINGS, json)],
    ["a ready Request", (gate: SessionGate, send: typeof fetch) => gate.wrap(send)(new Request(THINGS, json))],
  ])("sends a write as one Request with the same method, headers and body (%s)", async (_label, call) => {
    const gate = signedIn();
    const send = answering(reply(201));
    await call(gate, send);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0]).toHaveLength(1);
    const sent = send.mock.calls[0][0];
    expect(sent).toBeInstanceOf(Request);
    const request = sent as Request;
    expect(request.url).toBe(THINGS);
    expect(request.method).toBe("POST");
    expect(request.headers.get("content-type")).toBe("application/json");
    expect(await request.text()).toBe(json.body);
  });

  it("does not send a write made after the session ended", async () => {
    const gate = signedIn();
    await endSession(gate);
    const send = answering(reply(200));
    const held = gate.wrap(send)(THINGS, POST);
    expect(await settled(held)).toBe(false);
    expect(send).not.toHaveBeenCalled();
  });

  it("holds a read made after the session ended and sends it on the same person's resume", async () => {
    const gate = signedIn();
    await endSession(gate);
    const before = gate.ended();
    const listener = vi.fn();
    gate.subscribe(listener);
    const send = answering(reply(200));
    const read = gate.wrap(send)(THINGS, { method: "GET" });
    expect(await settled(read)).toBe(false);
    expect(send).not.toHaveBeenCalled();
    expect(before).toStrictEqual(ALICE);
    expect(gate.ended()).toBe(before);
    expect(listener).not.toHaveBeenCalled();
    expect(gate.resume(ALICE.id)).toBe(true);
    expect((await read).status).toBe(200);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("tells listeners once when two writes in flight are both refused", async () => {
    const gate = signedIn();
    const kept = vi.fn();
    const removed = vi.fn();
    gate.subscribe(kept);
    const unsubscribe = gate.subscribe(removed);
    unsubscribe();
    const send = answering(reply(401));
    const first = gate.wrap(send)(THINGS, POST);
    const second = gate.wrap(send)(THINGS, POST);
    expect(await settled(first)).toBe(false);
    expect(await settled(second)).toBe(false);
    expect(send).toHaveBeenCalledTimes(2);
    expect(kept).toHaveBeenCalledTimes(1);
    expect(removed).not.toHaveBeenCalled();
    expect(gate.ended()).toStrictEqual(ALICE);
  });

  it("reports only the id and e-mail, as one stable object", async () => {
    const gate = createSessionGate();
    const person = { ...ALICE, role: "editor" };
    gate.setUser(person);
    await endSession(gate);
    expect(gate.ended()).toStrictEqual(ALICE);
    expect(gate.ended()).toBe(gate.ended());
  });

  it("keeps the ended session and the held write when the same person is set again", async () => {
    const gate = signedIn();
    await endSession(gate);
    const before = gate.ended();
    const listener = vi.fn();
    gate.subscribe(listener);
    const send = answering(reply(200));
    const held = gate.wrap(send)(THINGS, POST);
    gate.setUser({ id: ALICE.id, email: NEW_EMAIL });
    expect(before).toStrictEqual(ALICE);
    expect(gate.ended()).toBe(before);
    expect(listener).not.toHaveBeenCalled();
    expect(await settled(held)).toBe(false);
    expect(await settled(gate.wrap(send)(THINGS, POST))).toBe(false);
    expect(send).not.toHaveBeenCalled();
  });

  it("reports the new e-mail when the session ends after it changed", async () => {
    const gate = signedIn();
    gate.setUser({ id: ALICE.id, email: NEW_EMAIL });
    await endSession(gate);
    expect(gate.ended()).toStrictEqual({ id: ALICE.id, email: NEW_EMAIL });
  });
});

describe("held writes after sign-in", () => {
  const ann = { id: "u1", email: "ann@example.com" };
  const bob = { id: "u2", email: "bob@example.com" };
  const at = (path: string) => `https://api.example.com/${path}`;
  const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

  type Call = { request: Request; answer: (status: number, body?: string) => void; fail: (error: unknown) => void };

  function open() {
    const calls: Call[] = [];
    const send: typeof fetch = async (input, init) => {
      const request = new Request(input, init);
      return new Promise<Response>((resolve, reject) => {
        calls.push({
          request,
          answer: (status, body) => resolve(new Response(body ?? null, { status })),
          fail: reject,
        });
      });
    };
    const gate = createSessionGate({ ignore: (url) => url.includes("/auth/") });
    gate.setUser(ann);
    const request = gate.wrap(send);
    const post = (path: string, signal?: AbortSignal) =>
      request(at(path), { method: "POST", body: path, signal: signal ?? null });
    const answer = async (index: number, status: number, body?: string) => {
      calls[index]!.answer(status, body);
      await settle();
    };
    const bodies = () => Promise.all(calls.map((call) => call.request.clone().text()));
    return { gate, calls, request, post, answer, bodies };
  }

  function watch(promise: Promise<Response>) {
    const seen = { done: false };
    const mark = () => {
      seen.done = true;
    };
    promise.then(mark, mark);
    return seen;
  }

  function stubMicrotasks(): Array<() => void> {
    const queued: Array<() => void> = [];
    vi.stubGlobal("queueMicrotask", (task: () => void) => {
      queued.push(task);
    });
    return queued;
  }

  function thrownBy(tasks: Array<() => void>): unknown[] {
    const thrown: unknown[] = [];
    for (const task of tasks) {
      try {
        task();
      } catch (error) {
        thrown.push(error);
      }
    }
    return thrown;
  }

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("sends held writes once, one at a time, in the order they were made", async () => {
    const { gate, calls, post, answer, bodies } = open();
    const a = post("a");
    const b = post("b");
    await answer(1, 401);
    await answer(0, 401);
    const c = post("c");
    await settle();
    expect(calls).toHaveLength(2);
    gate.setUser({ id: "u1", email: "ann.new@example.com" });
    expect(gate.resume(ann.id)).toBe(true);
    expect(gate.ended()).toBeNull();
    expect(calls).toHaveLength(2);
    gate.setUser(ann);
    await settle();
    expect(calls).toHaveLength(3);
    await answer(2, 201);
    expect(calls).toHaveLength(4);
    await answer(3, 202);
    expect(calls).toHaveLength(5);
    await answer(4, 203);
    expect([(await a).status, (await b).status, (await c).status]).toEqual([201, 202, 203]);
    expect(await bodies()).toEqual(["a", "b", "a", "b", "c"]);
  });

  it("gives a failed repeat its error and goes on", async () => {
    const { gate, calls, post, answer } = open();
    const a = post("a");
    const b = post("b");
    await answer(0, 401);
    await answer(1, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    const offline = new TypeError("offline");
    const failed = expect(a).rejects.toBe(offline);
    calls[2]!.fail(offline);
    await failed;
    await settle();
    expect(calls).toHaveLength(4);
    await answer(3, 200);
    expect((await b).status).toBe(200);
  });

  it("runs one drain at a time and ignores a late refused repeat", async () => {
    const { gate, calls, request, post, answer } = open();
    const a = post("a");
    const b = post("b");
    await answer(0, 401);
    await answer(1, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(3);
    const read = request(at("list"));
    await settle();
    expect(calls).toHaveLength(3);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(3);
    await answer(2, 401);
    expect((await a).status).toBe(401);
    expect(gate.ended()).toBeNull();
    expect(calls).toHaveLength(4);
    await answer(3, 200);
    expect((await b).status).toBe(200);
    expect(calls).toHaveLength(5);
    await answer(4, 200);
    expect((await read).status).toBe(200);
  });

  const raw = new Uint8Array([0, 1, 255, 13, 10, 128]);
  const text = '{"name":"é"}';

  it.each([
    [
      "a form with a file",
      raw,
      (request: typeof fetch) => {
        const form = new FormData();
        form.append("file", new File([raw], "part.bin", { type: "application/octet-stream" }));
        return request(at("files"), {
          method: "POST",
          body: form,
          credentials: "include",
          keepalive: true,
          headers: { "x-trace": "t-1" },
        });
      },
    ],
    [
      "a Request object",
      new TextEncoder().encode(text),
      (request: typeof fetch) =>
        request(
          new Request(at("things/1"), {
            method: "PATCH",
            headers: { "content-type": "application/json", "x-trace": "t-1" },
            body: text,
            credentials: "include",
            keepalive: true,
          }),
        ),
    ],
  ])("repeats the same bytes of %s", async (_name, carries, start) => {
    const { gate, calls, request, answer } = open();
    const held = start(request);
    await answer(0, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(2);
    const first = calls[0]!.request;
    const again = calls[1]!.request;
    expect(again.method).toBe(first.method);
    expect(again.url).toBe(first.url);
    expect(again.headers.get("content-type")).toBe(first.headers.get("content-type"));
    expect(first.credentials).toBe("include");
    expect(again.credentials).toBe(first.credentials);
    expect(first.keepalive).toBe(true);
    expect(again.keepalive).toBe(first.keepalive);
    expect(first.headers.get("x-trace")).toBe("t-1");
    expect(again.headers.get("x-trace")).toBe(first.headers.get("x-trace"));
    const sent = new Uint8Array(await first.arrayBuffer());
    expect(sent.join(",")).toContain(carries.join(","));
    expect(new Uint8Array(await again.arrayBuffer())).toEqual(sent);
    await answer(1, 200);
    expect((await held).status).toBe(200);
  });

  it.each([
    ["refused before", false],
    ["never sent", true],
  ])("gives a refused repeat to its caller and stops: %s", async (_name, neverSent) => {
    const { gate, calls, request, post, answer, bodies } = open();
    if (neverSent) {
      void request(at("list"));
      await answer(0, 401);
    }
    const a = post("a");
    if (!neverSent) await answer(0, 401);
    const b = post("b");
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(2);
    await answer(1, 401);
    expect((await a).status).toBe(401);
    expect(gate.ended()).toEqual(ann);
    expect(calls).toHaveLength(2);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(3);
    await answer(2, 200);
    expect((await b).status).toBe(200);
    expect((await bodies())[2]).toBe("b");
  });

  it("tells listeners when the window opens and closes", async () => {
    const { gate, post, answer } = open();
    const seen: (string | null)[] = [];
    gate.subscribe(() => seen.push(gate.ended()?.id ?? null));
    const a = post("a");
    await answer(0, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    await answer(1, 401);
    await a;
    gate.setUser(null);
    expect(seen).toEqual(["u1", null, "u1", null]);
  });

  it("sends nothing when another person signs in", async () => {
    const { gate, calls, post, answer } = open();
    const a = post("a");
    await answer(0, 401);
    const b = post("b");
    const first = watch(a);
    const second = watch(b);
    const before = gate.ended();
    expect(gate.resume(bob.id)).toBe(false);
    await settle();
    expect(calls).toHaveLength(1);
    expect(gate.ended()).toBe(before);
    expect(first.done).toBe(false);
    expect(second.done).toBe(false);
  });

  it("stays spent", async () => {
    const { gate, calls, request, post, answer } = open();
    void post("a");
    await answer(0, 401);
    gate.resume(bob.id);
    expect(gate.resume(ann.id)).toBe(false);
    gate.setUser(null);
    gate.setUser(bob);
    gate.setUser(ann);
    expect(gate.ended()).toEqual(ann);
    const late = watch(post("late"));
    await settle();
    expect(calls).toHaveLength(1);
    expect(late.done).toBe(false);
    void request(at("auth/login"), { method: "POST", body: "x" });
    await settle();
    expect(calls).toHaveLength(2);
  });

  it("never resends a write that was on its way when the gate was spent", async () => {
    const { gate, calls, post, answer } = open();
    const controller = new AbortController();
    void post("a");
    const x = post("x", controller.signal);
    const seen = watch(x);
    await answer(0, 401);
    expect(gate.resume(bob.id)).toBe(false);
    await answer(1, 401);
    controller.abort();
    await settle();
    expect(calls).toHaveLength(2);
    expect(seen.done).toBe(false);
  });

  it.each([null, bob])("answers held callers on a user change to %j", async (next) => {
    const { gate, calls, post, answer } = open();
    const a = post("a");
    await answer(0, 401, "from the server");
    const b = post("b");
    const heard: unknown[] = [];
    gate.subscribe(() => heard.push(gate.ended()));
    gate.setUser(next);
    const first = await a;
    expect(first.status).toBe(401);
    expect(await first.text()).toBe("from the server");
    const second = await b;
    expect(second.status).toBe(401);
    expect(await second.text()).toBe("");
    expect(gate.ended()).toBeNull();
    expect(heard).toEqual([null]);
    await settle();
    expect(calls).toHaveLength(1);
  });

  it("stops a running drain on a user change", async () => {
    const { gate, calls, post, answer } = open();
    const a = post("a");
    const b = post("b");
    await answer(0, 401);
    await answer(1, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(3);
    gate.setUser(bob);
    expect((await b).status).toBe(401);
    await answer(2, 401);
    expect((await a).status).toBe(401);
    expect(gate.ended()).toBeNull();
    expect(calls).toHaveLength(3);
  });

  it("spends nothing on a resume with no user", async () => {
    const { gate, calls, post, answer } = open();
    gate.setUser(null);
    expect(gate.resume(ann.id)).toBe(false);
    gate.setUser(ann);
    const a = post("a");
    await answer(0, 401);
    expect(gate.ended()).toEqual(ann);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    await answer(1, 200);
    expect((await a).status).toBe(200);
    expect(calls).toHaveLength(2);
  });

  it.each([
    ["refused before", false],
    ["never sent", true],
  ])("drops an aborted held request: %s", async (_name, neverSent) => {
    const { gate, calls, request, post, answer, bodies } = open();
    const controller = new AbortController();
    const reason = new Error("page left");
    if (neverSent) {
      void request(at("list"));
      await answer(0, 401);
    }
    const a = post("a", controller.signal);
    if (!neverSent) await answer(0, 401);
    const b = post("b");
    controller.abort(reason);
    await expect(a).rejects.toBe(reason);
    expect(gate.ended()).toEqual(ann);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(2);
    expect((await bodies())[1]).toBe("b");
    await answer(1, 200);
    expect((await b).status).toBe(200);
  });

  it("rejects at once a request already aborted", async () => {
    const { gate, calls, request, post, answer, bodies } = open();
    void request(at("list"));
    await answer(0, 401);
    const controller = new AbortController();
    const reason = new Error("page left");
    controller.abort(reason);
    await expect(post("a", controller.signal)).rejects.toBe(reason);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(2);
    expect(await bodies()).not.toContain("a");
  });

  it.each([200, 401])("sends a late refused write once more with no window (second answer %i)", async (second) => {
    const { gate, calls, post, answer, bodies } = open();
    const a = post("a");
    const x = post("x");
    await answer(0, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    await answer(2, 200);
    await a;
    const heard = vi.fn();
    gate.subscribe(heard);
    await answer(1, 401);
    expect(gate.ended()).toBeNull();
    expect(heard).not.toHaveBeenCalled();
    expect(calls).toHaveLength(4);
    expect((await bodies())[3]).toBe("x");
    await answer(3, second);
    expect((await x).status).toBe(second);
    expect(gate.ended()).toEqual(second === 401 ? ann : null);
    expect(calls).toHaveLength(4);
  });

  it("keeps a late write held while the window is open again", async () => {
    const { gate, calls, post, answer } = open();
    const a = post("a");
    const x = post("x");
    await answer(0, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    await answer(2, 401);
    await a;
    const seen = watch(x);
    await answer(1, 401);
    expect(calls).toHaveLength(3);
    expect(seen.done).toBe(false);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(4);
    await answer(3, 200);
    expect((await x).status).toBe(200);
  });

  it.each([200, 401])("sends a late refused read once more with no window (second answer %i)", async (second) => {
    const { gate, calls, request, post, answer } = open();
    const read = request(at("list"));
    const a = post("a");
    await answer(1, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    await answer(2, 200);
    await a;
    await answer(0, 401);
    expect(calls).toHaveLength(4);
    await answer(3, second);
    expect((await read).status).toBe(second);
    expect(gate.ended()).toEqual(second === 401 ? ann : null);
  });

  it.each([
    ["GET", null],
    ["GET", bob],
    ["POST", null],
    ["POST", bob],
  ])("ignores a 401 that belongs to the previous user: %s, then %j", async (method, next) => {
    const { gate, calls, request, answer } = open();
    const old = request(at("things"), { method });
    gate.setUser(next);
    await answer(0, 401);
    expect((await old).status).toBe(401);
    expect(gate.ended()).toBeNull();
    expect(calls).toHaveLength(1);
  });

  it("sends two held reads together once the held writes are done", async () => {
    const { gate, calls, request, post, answer } = open();
    const a = post("a");
    await answer(0, 401);
    const first = request(at("list"));
    const second = request(at("items"));
    await settle();
    expect(calls).toHaveLength(1);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(2);
    await answer(1, 200);
    expect((await a).status).toBe(200);
    expect(calls).toHaveLength(4);
    await answer(2, 200);
    await answer(3, 201);
    expect([(await first).status, (await second).status]).toEqual([200, 201]);
  });

  it("holds a read until the last of two held writes is sent", async () => {
    const { gate, calls, request, post, answer } = open();
    const a = post("a");
    const b = post("b");
    await answer(0, 401);
    await answer(1, 401);
    const read = request(at("list"));
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(3);
    await answer(2, 200);
    expect(calls).toHaveLength(4);
    await answer(3, 200);
    expect(calls).toHaveLength(5);
    await answer(4, 200);
    expect([(await a).status, (await b).status, (await read).status]).toEqual([200, 200, 200]);
  });

  it("keeps the reads held when a write is answered 401 again during the repeats", async () => {
    const { gate, calls, request, post, answer } = open();
    const a = post("a");
    const b = post("b");
    await answer(0, 401);
    await answer(1, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(3);
    const read = request(at("list"));
    await settle();
    expect(calls).toHaveLength(3);
    await answer(2, 401);
    expect((await a).status).toBe(401);
    expect(gate.ended()).toEqual(ann);
    expect(calls).toHaveLength(3);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(4);
    await answer(3, 200);
    expect((await b).status).toBe(200);
    expect(calls).toHaveLength(5);
    await answer(4, 200);
    expect((await read).status).toBe(200);
  });

  it("drops a held read that is aborted and never sends it", async () => {
    const { gate, calls, request, post, answer, bodies } = open();
    const a = post("a");
    await answer(0, 401);
    const controller = new AbortController();
    const reason = new Error("page left");
    const read = request(at("list"), { signal: controller.signal });
    controller.abort(reason);
    await expect(read).rejects.toBe(reason);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(2);
    expect((await bodies())[1]).toBe("a");
    await answer(1, 200);
    expect((await a).status).toBe(200);
  });

  it("repeats a held read with the headers, credentials and cache it was made with", async () => {
    const { gate, calls, request, post, answer } = open();
    const a = post("a");
    await answer(0, 401);
    const read = request(at("list"), {
      headers: { "X-View": "grid" },
      credentials: "include",
      cache: "no-store",
    });
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    await answer(1, 200);
    expect((await a).status).toBe(200);
    const repeat = calls[2]!.request;
    expect(repeat.headers.get("X-View")).toBe("grid");
    expect(repeat.credentials).toBe("include");
    expect(repeat.cache).toBe("no-store");
    await answer(2, 200);
    expect((await read).status).toBe(200);
  });

  it("leaves a read unsettled when another person signs in while the read is in flight", async () => {
    const { gate, calls, request, answer } = open();
    const read = request(at("list"));
    const seen = watch(read);
    await settle();
    expect(calls).toHaveLength(1);
    expect(gate.resume(bob.id)).toBe(false);
    await answer(0, 200);
    expect(seen.done).toBe(false);
  });

  it("leaves a read's repeat unsettled when another person signs in while the repeat is in flight", async () => {
    const { gate, calls, request, post, answer } = open();
    void post("a");
    await answer(0, 401);
    const read = request(at("list"));
    const seen = watch(read);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    await answer(1, 200);
    expect(calls).toHaveLength(3);
    expect(gate.resume(bob.id)).toBe(false);
    await answer(2, 200);
    expect(seen.done).toBe(false);
  });

  it("neither sends nor settles a read made after another person signs in while the session has not ended", async () => {
    const { gate, calls, request } = open();
    expect(gate.resume(bob.id)).toBe(false);
    expect(gate.ended()).toBeNull();
    const read = request(at("list"));
    expect(await settled(read)).toBe(false);
    expect(calls).toHaveLength(0);
  });

  it("neither sends nor settles a read made after the gate is spent", async () => {
    const { gate, calls, request, post, answer } = open();
    post("a");
    await answer(0, 401);
    expect(gate.resume("u2")).toBe(false);
    const read = request(at("list"));
    expect(await settled(read)).toBe(false);
    expect(calls).toHaveLength(1);
  });

  it("queues a new write behind the held ones while they are being sent", async () => {
    const { gate, calls, post, answer, bodies } = open();
    const a = post("a");
    const b = post("b");
    await answer(0, 401);
    await answer(1, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(3);
    const c = post("c");
    await settle();
    expect(calls).toHaveLength(3);
    await answer(2, 200);
    expect(calls).toHaveLength(4);
    await answer(3, 200);
    expect(calls).toHaveLength(5);
    await answer(4, 200);
    expect([(await a).status, (await b).status, (await c).status]).toEqual([200, 200, 200]);
    expect(await bodies()).toEqual(["a", "b", "a", "b", "c"]);
    const d = post("d");
    await settle();
    expect(calls).toHaveLength(6);
    await answer(5, 200);
    expect((await d).status).toBe(200);
  });

  it("sends the held writes before the requests a listener makes as the window closes", async () => {
    const { gate, calls, request, post, answer } = open();
    const a = post("a");
    await answer(0, 401);
    const sent = () => calls.map((call) => call.request.url.split("/").pop());
    gate.subscribe(() => {
      void request(at("list"));
      void post("c");
    });
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(sent()).toEqual(["a", "a"]);
    await answer(1, 200);
    expect(sent()).toEqual(["a", "a", "c"]);
    await answer(2, 200);
    expect(sent()).toEqual(["a", "a", "c", "list"]);
    expect((await a).status).toBe(200);
  });

  it("leaves a repeat answered 401 after the gate was spent unsettled", async () => {
    const { gate, calls, post, answer } = open();
    const listener = vi.fn();
    gate.subscribe(listener);
    const a = post("a");
    const seen = watch(a);
    await answer(0, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(2);
    expect(gate.resume(bob.id)).toBe(false);
    listener.mockClear();
    await answer(1, 401);
    expect(gate.ended()).toBeNull();
    expect(listener).not.toHaveBeenCalled();
    expect(seen.done).toBe(false);
  });

  it("keeps the write path and the other listeners going when a listener throws", async () => {
    const queued = stubMicrotasks();
    const error = new Error("listener failed");
    const { gate, calls, post, answer } = open();
    gate.subscribe(() => {
      throw error;
    });
    const other = vi.fn();
    gate.subscribe(other);
    const a = post("a");
    await answer(0, 401);
    expect(other).toHaveBeenCalledTimes(1);
    expect(gate.ended()).toEqual(ann);
    expect(thrownBy(queued)).toEqual([error]);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    expect(calls).toHaveLength(2);
    await answer(1, 200);
    expect((await a).status).toBe(200);
  });

  it("keeps resume and the repeat going when a listener throws", async () => {
    const queued = stubMicrotasks();
    const error = new Error("listener failed");
    const { gate, calls, post, answer } = open();
    let broken = false;
    gate.subscribe(() => {
      if (broken) throw error;
    });
    const other = vi.fn();
    gate.subscribe(other);
    const a = post("a");
    await answer(0, 401);
    broken = true;
    expect(gate.resume(ann.id)).toBe(true);
    expect(other).toHaveBeenCalledTimes(2);
    await settle();
    expect(calls).toHaveLength(2);
    expect(thrownBy(queued)).toEqual([error]);
    await answer(1, 200);
    expect((await a).status).toBe(200);
  });

  it("keeps a refused repeat's answer and the other listeners going when a listener throws", async () => {
    const queued = stubMicrotasks();
    const error = new Error("listener failed");
    const { gate, post, answer } = open();
    let broken = false;
    gate.subscribe(() => {
      if (broken) throw error;
    });
    const other = vi.fn();
    gate.subscribe(other);
    const a = post("a");
    await answer(0, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    broken = true;
    await answer(1, 401);
    expect((await a).status).toBe(401);
    expect(gate.ended()).toEqual(ann);
    expect(other).toHaveBeenCalledTimes(3);
    expect(thrownBy(queued)).toEqual([error]);
  });

  it.each<[string, (gate: SessionGate, controller: AbortController) => void]>([
    ["sent in the drain", (gate) => {
      gate.resume(ann.id);
    }],
    ["dropped on a change of person", (gate) => {
      gate.setUser(bob);
    }],
    ["dropped when the gate is spent", (gate) => {
      gate.resume(bob.id);
    }],
    ["aborted", (_gate, controller) => {
      controller.abort();
    }],
  ])("takes the abort listener off a held write that leaves the queue (%s)", async (_name, leave) => {
    const made: Request[] = [];
    const Recording = class extends Request {
      constructor(input: RequestInfo | URL, init?: RequestInit) {
        super(input, init);
        made.push(this);
      }
    };
    vi.stubGlobal("Request", Recording);
    const { gate, post, answer } = open();
    const controller = new AbortController();
    const a = post("a", controller.signal);
    void a.catch(() => {});
    const sent = made[0]!.signal;
    const add = vi.spyOn(sent, "addEventListener");
    const remove = vi.spyOn(sent, "removeEventListener");
    await answer(0, 401);
    expect(add).toHaveBeenCalledTimes(1);
    const listener = add.mock.calls[0]![1];
    leave(gate, controller);
    await settle();
    expect(remove).toHaveBeenCalledWith("abort", listener);
    expect(remove).toHaveBeenCalledTimes(1);
  });

  it("runs every listener on each change", async () => {
    const gate = signedIn();
    const first = vi.fn();
    const second = vi.fn();
    gate.subscribe(first);
    gate.subscribe(second);
    await endSession(gate);
    expect(first).toHaveBeenCalledTimes(1);
    expect(second).toHaveBeenCalledTimes(1);
    gate.setUser(null);
    expect(first).toHaveBeenCalledTimes(2);
    expect(second).toHaveBeenCalledTimes(2);
  });

  it("never sends or settles a write made after the gate is spent", async () => {
    const { gate, calls, post, answer } = open();
    const a = post("a");
    await answer(0, 401);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    await answer(1, 200);
    expect((await a).status).toBe(200);
    expect(gate.resume(bob.id)).toBe(false);
    const late = watch(post("late"));
    await settle();
    expect(calls).toHaveLength(2);
    expect(late.done).toBe(false);
  });

  it("calls no console method and touches no storage in a whole round", async () => {
    const touched: string[] = [];
    const storage = (name: string) =>
      new Proxy(
        {},
        {
          get: (_target, key) => {
            touched.push(`${name}.get ${String(key)}`);
            return undefined;
          },
          set: (_target, key) => {
            touched.push(`${name}.set ${String(key)}`);
            return true;
          },
          has: (_target, key) => {
            touched.push(`${name}.has ${String(key)}`);
            return false;
          },
          deleteProperty: (_target, key) => {
            touched.push(`${name}.delete ${String(key)}`);
            return true;
          },
        },
      );
    vi.stubGlobal("localStorage", storage("localStorage"));
    vi.stubGlobal("sessionStorage", storage("sessionStorage"));
    const names = (Object.keys(console) as Array<keyof Console>).filter((name) => typeof console[name] === "function");
    const spies = names.map((name) => vi.spyOn(console, name));
    const { gate, calls, post, answer } = open();
    const held = post("a");
    await answer(0, 401);
    const second = createSessionGate();
    second.setUser(ALICE);
    expect(second.resume(bob.id)).toBe(false);
    expect(gate.resume(ann.id)).toBe(true);
    await settle();
    await answer(1, 401);
    expect((await held).status).toBe(401);
    gate.setUser(null);
    expect(calls).toHaveLength(2);
    expect(touched).toEqual([]);
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });
});
