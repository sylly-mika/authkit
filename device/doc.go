// Package device remembers a person's browsers, one audience at a time.
//
// Trust mints a device token for the caller's session and returns it once; the app keeps it in a long-lived HttpOnly cookie and passes it back as authkit.Meta.DeviceToken. Only its hash is stored. A device stays trusted for its audience's TTL from Trust. List, Forget and ForgetAll manage the caller's devices; forgetting a device does not end its sessions.
package device
