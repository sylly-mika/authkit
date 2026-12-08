export type SessionUser = { id: string; email: string };

export type SessionGate = {
  wrap: (send: typeof fetch) => typeof fetch;
  setUser: (user: SessionUser | null) => void;
  subscribe: (listener: () => void) => () => void;
  ended: () => SessionUser | null;
  resume: (userId: string) => boolean;
};

type Held = {
  order: number;
  request: Request;
  send: typeof fetch;
  refused: Response | null;
  resolve: (response: Response) => void;
  reject: (reason: unknown) => void;
  onAbort: () => void;
};

const READS = new Set(["GET", "HEAD", "OPTIONS"]);

function forever(): Promise<Response> {
  return new Promise<Response>(() => {});
}

export function createSessionGate(options: { ignore?: (url: string) => boolean } = {}): SessionGate {
  let user: SessionUser | null = null;
  let endedUser: SessionUser | null = null;
  let spent = false;
  let draining = false;
  let people = 0;
  let resumes = 0;
  let made = 0;
  const queue: Held[] = [];
  const listeners = new Set<() => void>();

  function setEnded(next: SessionUser | null): void {
    if (endedUser === next) return;
    endedUser = next;
    for (const listener of [...listeners]) {
      try {
        listener();
      } catch (error) {
        queueMicrotask(() => {
          throw error;
        });
      }
    }
  }

  function end(): void {
    if (endedUser === null) setEnded(user);
  }

  function leave(held: Held): void {
    held.request.signal.removeEventListener("abort", held.onAbort);
  }

  function hold(request: Request, send: typeof fetch, refused: Response | null, order: number): Promise<Response> {
    return new Promise<Response>((resolve, reject) => {
      const { signal } = request;
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      const held: Held = {
        order,
        request,
        send,
        refused,
        resolve,
        reject,
        onAbort: () => {
          const index = queue.indexOf(held);
          if (index === -1) return;
          queue.splice(index, 1);
          leave(held);
          reject(signal.reason);
        },
      };
      const at = queue.findIndex((other) => other.order > order);
      if (at === -1) queue.push(held);
      else queue.splice(at, 0, held);
      signal.addEventListener("abort", held.onAbort, { once: true });
    });
  }

  async function drain(): Promise<void> {
    if (draining) return;
    draining = true;
    // WHY: the caller adopts the new session right after resume, so no repeat may leave before resume returns.
    await null;
    while (endedUser === null) {
      const held = queue.find((other) => !READS.has(other.request.method));
      if (held === undefined) break;
      queue.splice(queue.indexOf(held), 1);
      leave(held);
      const person = people;
      const round = resumes;
      try {
        const response = await held.send(held.request);
        if (response.status === 401 && spent) break;
        if (response.status === 401 && person === people && round === resumes) end();
        held.resolve(response);
      } catch (error) {
        held.reject(error);
      }
    }
    draining = false;
    if (endedUser !== null || spent) return;
    for (const held of queue.splice(0)) void repeatRead(held);
  }

  async function repeatRead(held: Held): Promise<void> {
    leave(held);
    const person = people;
    const round = resumes;
    try {
      const response = await held.send(held.request);
      if (spent) return;
      if (response.status === 401 && person === people && round === resumes) end();
      held.resolve(response);
    } catch (error) {
      held.reject(error);
    }
  }

  function wrap(send: typeof fetch): typeof fetch {
    const gated: typeof fetch = async (input, init) => {
      const order = ++made;
      const url = input instanceof Request ? input.url : String(input);
      if (user === null || options.ignore?.(url)) return send(input, init);
      const person = people;
      const round = resumes;
      if (spent) return forever();
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      if (READS.has(method)) {
        if (endedUser !== null || draining) return hold(new Request(input, init), send, null, order);
        const response = await send(input, init);
        if (spent) return forever();
        if (response.status !== 401 || person !== people) return response;
        const answer = hold(new Request(input, init), send, response, order);
        if (round === resumes) end();
        void drain();
        return answer;
      }
      const request = new Request(input, init);
      // WHY: a new write must not overtake the held ones, or the older save would overwrite the newer.
      if (endedUser !== null || draining) return hold(request, send, null, order);
      const response = await send(request.clone());
      if (response.status !== 401 || person !== people) return response;
      if (spent) return forever();
      const answer = hold(request, send, response, order);
      if (round === resumes) end();
      void drain();
      return answer;
    };
    return gated;
  }

  function setUser(next: SessionUser | null): void {
    if (spent) return;
    const samePerson = next !== null && next.id === user?.id;
    user = next === null ? null : { id: next.id, email: next.email };
    if (samePerson) return;
    people += 1;
    for (const held of queue.splice(0)) {
      leave(held);
      held.resolve(held.refused ?? new Response(null, { status: 401 }));
    }
    setEnded(null);
  }

  function resume(userId: string): boolean {
    if (spent || user === null) return false;
    if (userId !== user.id) {
      spent = true;
      for (const held of queue.splice(0)) leave(held);
      return false;
    }
    resumes += 1;
    setEnded(null);
    void drain();
    return true;
  }

  function subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  if (typeof window !== "undefined") {
    window.addEventListener("beforeunload", (event) => {
      if (spent) event.stopImmediatePropagation();
    });
  }

  return { wrap, setUser, subscribe, ended: () => endedUser, resume };
}
