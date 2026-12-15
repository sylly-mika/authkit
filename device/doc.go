// Package device remembers a person's browsers, one audience at a time.
//
// Trust mints a device token for the caller's session and returns it once; the app keeps it in a long-lived HttpOnly cookie and passes it back as authkit.Meta.DeviceToken. Only its hash is stored. A device stays trusted for its audience's TTL from Trust. List, Forget and ForgetAll manage the caller's devices; forgetting a device does not end its sessions.
// With AudienceRules.On, a password or passkey sign-in from a device the audience does not trust returns a SecondStep with authkit.ReasonNewDevice that an emailed code finishes; authkit.Meta.TrustDevice on VerifySecondStep trusts the device once it passes.
package device
