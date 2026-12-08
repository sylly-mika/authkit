// @vitest-environment node
import { describe, expect, it, vi } from "vitest";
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
  await gate.wrap(answering(reply(401)))(THINGS);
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
    "gives a read its 401 at once and reports the ended session (%s)",
    async (method) => {
      const gate = signedIn();
      const listener = vi.fn();
      gate.subscribe(listener);
      const answer = reply(401);
      const init = { method };
      const send = answering(answer);
      expect(await gate.wrap(send)(THINGS, init)).toBe(answer);
      expect(send).toHaveBeenCalledTimes(1);
      expect(send.mock.calls[0][0]).toBe(THINGS);
      expect(send.mock.calls[0][1]).toBe(init);
      expect(gate.ended()).toStrictEqual(ALICE);
      expect(listener).toHaveBeenCalledTimes(1);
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

  it("still sends a read after the session ended", async () => {
    const gate = signedIn();
    await endSession(gate);
    const before = gate.ended();
    const listener = vi.fn();
    gate.subscribe(listener);
    const ok = answering(reply(200));
    const denied = answering(reply(401));
    expect((await gate.wrap(ok)(THINGS, { method: "GET" })).status).toBe(200);
    expect((await gate.wrap(denied)(THINGS, { method: "GET" })).status).toBe(401);
    expect(ok).toHaveBeenCalledTimes(1);
    expect(denied).toHaveBeenCalledTimes(1);
    expect(before).toStrictEqual(ALICE);
    expect(gate.ended()).toBe(before);
    expect(listener).not.toHaveBeenCalled();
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
