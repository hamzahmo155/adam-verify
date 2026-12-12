# ADAM native bridge contract

The agent runtime communicates only with `http://127.0.0.1:8765`. The native
application binds to loopback and requires `Authorization: Bearer <token>` for
all endpoints except `GET /health`.

The token is generated for the native application process and displayed in the
app status screen. It must be copied into the on-device runtime as
`ANDROID_BRIDGE_TOKEN`; it is never accepted in a URL or written to logs.

## Implemented actions

- `GET /health`, `GET /screen/state`
- `POST /input/tap`, `/input/swipe`, `/input/text`
- `POST /navigation/back`, `/navigation/home`, `/navigation/recent`
- `POST /app/launch`
- `POST /clipboard/set`, `GET /clipboard/get`
- `POST /device/volume`
- contacts, phone lifecycle, and voice endpoints already used by ADAM

An unavailable feature returns `{ "ok": false, "error": "UNSUPPORTED_ENDPOINT" }`.
The Node layer must treat that response as a failed action; it must never infer
success merely because an HTTP request completed.

## Deliberately deferred

Force-stopping other apps, lock-screen control, arbitrary key injection, and
screen capture need additional Android permissions or platform-specific
design. They remain unavailable until implemented with explicit user approval
and a verification test.
# Generic application launch platform precondition

`GET /app/launch-capability` is authenticated and read-only. It reports
`adam.app-launch-platform.v1`, `callerForeground`, `backgroundState`
(`AVAILABLE`, `UNAVAILABLE`, `UNKNOWN`), and `launchAvailable`. Availability
permits dispatch only; it is never proof that the requested application opened.

On the tested MIUI Android 14 device, the user must grant ADAM Native Bridge
**Display pop-up windows while running in the background** in the device's
application permission settings. The bridge reads its own UID's vendor app-op
10021 through the vendor-exposed `AppOpsManager.checkOpNoThrow(int,int,String)`
getter. There is no permission setter, shell execution, root, API-exemption
switch, accessibility permission workaround, or forced foreground recovery.
This getter is not part of the portable Android SDK; failed or unsupported
queries report UNKNOWN and refuse background dispatch. Other platforms currently
report UNKNOWN until a separately verified platform adapter exists.

Caller foreground state comes from native Activity lifecycle callbacks, not an
inferred package name or a persisted operator assertion. Foreground launches do
not require the background grant. The platform precondition is checked freshly
by `app.open`, and again inside `/app/launch` to handle revocation between checks.
Refusals report `APP_BACKGROUND_LAUNCH_UNAVAILABLE` or
`APP_LAUNCH_CAPABILITY_UNKNOWN` with `dispatched:false`. Accepted dispatch reports
`dispatched:true, verified:false`; ADAM independently observes the foreground and
requires equality with the locally resolved requested application.

Platform availability grants no user execution authority, package selection,
learning authority, or access to unrelated operations. Existing authenticated
operator task authority, installed-app resolution and instance rules still apply.

Reference implementations and platform context:
- https://github.com/DrKLO/Telegram/blob/master/TMessagesProj/src/main/java/org/telegram/messenger/XiaomiUtilities.java
- https://developer.android.com/guide/components/activities/secure-bal

