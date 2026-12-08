"use client";

import { useId, useLayoutEffect, useRef, useState, useSyncExternalStore } from "react";
import type { ReactNode } from "react";
import { createPortal } from "react-dom";
import type { SessionGate, SessionUser } from "./gate.js";
import { defaultLabels } from "./labels.js";
import type { SignInWindowLabels } from "./labels.js";
import { coverPage } from "./page.js";
import { windowStyles } from "./styles.js";

export type SignInResult = { userId: string; accept: () => void };

export type SignInWindowProps = {
  gate: SessionGate;
  signIn: (email: string, password: string) => Promise<SignInResult>;
  onLeave: () => void;
  errorText?: (error: unknown) => string;
  labels?: Partial<SignInWindowLabels>;
  className?: string;
  reload?: () => void;
};

const noUser = () => null;

export function SignInWindow(props: SignInWindowProps): ReactNode {
  const user = useSyncExternalStore(props.gate.subscribe, props.gate.ended, noUser);
  return user === null ? null : <OpenWindow key={user.id} {...props} user={user} />;
}

function OpenWindow({
  user,
  gate,
  signIn,
  onLeave,
  errorText,
  labels,
  className,
  reload = () => window.location.reload(),
}: SignInWindowProps & { user: SessionUser }) {
  const words = { ...defaultLabels, ...labels };
  const titleId = useId();
  const textId = useId();
  const [host] = useState(() => {
    const node = document.createElement("div");
    node.setAttribute("data-authkit-window", "");
    return node;
  });
  const [email, setEmail] = useState(user.email);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [otherPerson, setOtherPerson] = useState(false);
  const inFlight = useRef(false);
  const passwordRef = useRef<HTMLInputElement>(null);

  useLayoutEffect(() => {
    // WHY: read before coverPage, because inert takes the focus away.
    const before = document.activeElement;
    document.body.appendChild(host);
    const uncover = coverPage(host);
    passwordRef.current?.focus();
    return () => {
      uncover();
      host.remove();
      if (before instanceof HTMLElement) before.focus();
    };
  }, [host]);

  function failureText(error: unknown): string {
    try {
      return errorText?.(error) || words.failed;
    } catch (thrown) {
      // WHY: a throwing sentence must not leave the form stuck, so the error is rethrown outside the sign-in.
      queueMicrotask(() => {
        throw thrown;
      });
      return words.failed;
    }
  }

  async function submit(event: { preventDefault: () => void }) {
    event.preventDefault();
    if (inFlight.current) return;
    inFlight.current = true;
    const secret = password;
    setPassword("");
    setFailure(null);
    setBusy(true);
    let result: SignInResult;
    try {
      result = await signIn(email, secret);
    } catch (error) {
      setFailure(failureText(error));
      passwordRef.current?.focus();
      return;
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
    // WHY: the app may have dropped or changed the user while the request was out.
    if (gate.ended()?.id !== user.id) return;
    if (gate.resume(result.userId)) {
      result.accept();
    } else {
      setOtherPerson(true);
      reload();
    }
  }

  return createPortal(
    <>
      <style>{windowStyles}</style>
      <div className={className ? `aksw ${className}` : "aksw"}>
        <div
          className="aksw-panel"
          role="dialog"
          aria-modal="true"
          aria-labelledby={titleId}
          aria-describedby={textId}
        >
          <h2 id={titleId} className="aksw-title">
            {words.title}
          </h2>
          {otherPerson ? (
            <p id={textId} className="aksw-text" role="status">
              {words.otherUser}
            </p>
          ) : (
            <>
              <p id={textId} className="aksw-text">
                {words.text}
              </p>
              <form onSubmit={submit}>
                <label className="aksw-label">
                  {words.email}
                  <input
                    className="aksw-input"
                    type="email"
                    autoComplete="username"
                    required
                    readOnly={busy}
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                  />
                </label>
                <label className="aksw-label">
                  {words.password}
                  <input
                    ref={passwordRef}
                    className="aksw-input"
                    type="password"
                    autoComplete="current-password"
                    required
                    readOnly={busy}
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                  />
                </label>
                {failure === null ? null : (
                  <p className="aksw-error" role="alert">
                    {failure}
                  </p>
                )}
                <button type="submit" className="aksw-submit" disabled={busy}>
                  {busy ? words.submitting : words.submit}
                </button>
                <button type="button" className="aksw-leave" disabled={busy} onClick={() => onLeave()}>
                  {words.leave}
                </button>
              </form>
            </>
          )}
        </div>
      </div>
    </>,
    host,
  );
}
