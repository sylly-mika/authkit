export type SignInWindowLabels = {
  title: string;
  text: string;
  email: string;
  password: string;
  submit: string;
  submitting: string;
  leave: string;
  failed: string;
  otherUser: string;
};

export const defaultLabels: SignInWindowLabels = {
  title: "Your session has ended",
  text: "Sign in again to carry on where you were.",
  email: "Email",
  password: "Password",
  submit: "Sign in",
  submitting: "Signing in…",
  leave: "Go to the sign-in page (unsaved changes are lost)",
  failed: "Signing in did not work. Try again.",
  otherUser: "Signed in as someone else. The page is reloading.",
};
